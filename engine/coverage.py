"""
Coverage measurement utilities.

Three levels:
  1. Bitmap coverage — from AFL++ fuzzer_stats (bitmap_cvg, edges_found) — already polled
  2. Edge coverage   — afl-showmap -C over entire corpus
  3. Source coverage — llvm-cov (if target built with -fprofile-instr-generate)
                     — lcov/gcov  (if target built with --coverage)
"""

import asyncio
import json
import re
import shlex
import shutil
import subprocess
from pathlib import Path

from store import Job

# ── Level 2: afl-showmap corpus coverage ────────────────────────────────────
async def measure_edge_coverage(job: Job) -> dict:
    """Run afl-showmap -C over the best available corpus, return edge stats."""
    if not shutil.which("afl-showmap"):
        return {}

    src       = Path(job.workdir) / "src"
    corp_dirs = [
        Path(job.workdir) / "ensemble_corpus",
        Path(job.workdir) / "corpus_min",
        Path(job.workdir) / "output" / "master"  / "queue",
        Path(job.workdir) / "output" / "default" / "queue",
        Path(job.workdir) / "corpus",
    ]
    corpus = next((d for d in corp_dirs if d.exists() and any(d.iterdir())), None)
    if not corpus:
        return {}

    target = _find_target(src)
    if not target:
        return {}

    out_file = Path(job.workdir) / "_showmap_out.txt"
    cmd = (
        f"afl-showmap -C -i {shlex.quote(str(corpus))} "
        f"-o {shlex.quote(str(out_file))} "
        f"-- {shlex.quote(str(target))} @@"
    )
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd, cwd=str(src),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        # AFL++ prints "Edges: N / M (P%)" to stderr
        m = re.search(r"Edges:\s*(\d+)\s*/\s*(\d+)", stderr.decode(errors="replace"))
        if m:
            return {
                "edges_covered": int(m.group(1)),
                "edges_total":   int(m.group(2)),
                "pct":           round(int(m.group(1)) / int(m.group(2)) * 100, 2),
            }
    except Exception:
        pass
    return {}


# ── Level 3a: llvm-cov source coverage ──────────────────────────────────────
async def measure_llvm_coverage(job: Job) -> dict:
    """
    Runs the coverage target against corpus, merges profdata, returns
    a JSON summary with lines/functions/regions/branches coverage.
    Requires target to be built with -fprofile-instr-generate -fcoverage-mapping.
    """
    src        = Path(job.workdir) / "src"
    cov_target = _find_coverage_target(src)
    if not cov_target:
        return {}
    if not shutil.which("llvm-profdata") and not shutil.which("llvm-profdata-15"):
        return {}

    llvm_profdata = shutil.which("llvm-profdata") or shutil.which("llvm-profdata-15")
    llvm_cov      = shutil.which("llvm-cov")      or shutil.which("llvm-cov-15")

    corpus = _best_corpus(job)
    if not corpus:
        return {}

    prof_dir = Path(job.workdir) / "_profiles"
    prof_dir.mkdir(exist_ok=True)

    # run target on each corpus file
    tasks = []
    for i, f in enumerate(list(corpus.iterdir())[:200]):   # cap at 200 for speed
        env = f"LLVM_PROFILE_FILE={shlex.quote(str(prof_dir / f'{i}.profraw'))}"
        tasks.append(
            asyncio.create_subprocess_shell(
                f"{env} {shlex.quote(str(cov_target))} {shlex.quote(str(f))}",
                cwd=str(src),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        )

    procs = await asyncio.gather(*tasks, return_exceptions=True)
    await asyncio.gather(*[p.wait() for p in procs if not isinstance(p, Exception)])

    profdata = Path(job.workdir) / "coverage.profdata"
    raws     = list(prof_dir.glob("*.profraw"))
    if not raws:
        return {}

    merge_cmd = f"{llvm_profdata} merge -sparse {' '.join(shlex.quote(str(r)) for r in raws)} -o {shlex.quote(str(profdata))}"
    proc = await asyncio.create_subprocess_shell(merge_cmd, cwd=str(src),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    await proc.wait()
    if not profdata.exists():
        return {}

    # export summary JSON
    export_cmd = (
        f"{llvm_cov} export {shlex.quote(str(cov_target))} "
        f"-instr-profile={shlex.quote(str(profdata))} "
        f"-format=text -summary-only"
    )
    proc = await asyncio.create_subprocess_shell(export_cmd, cwd=str(src),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    stdout, _ = await proc.communicate()
    try:
        data = json.loads(stdout.decode())
        totals = data["data"][0]["totals"]
        return {
            "lines":     totals["lines"],
            "functions": totals["functions"],
            "regions":   totals["regions"],
            "branches":  totals.get("branches", {}),
        }
    except Exception:
        return {}


# ── Level 3b: gcov/lcov coverage ─────────────────────────────────────────────
async def measure_gcov_coverage(job: Job) -> dict | None:
    """
    Run afl-cov (if installed) or manual lcov pipeline.
    Returns path to HTML report dir, or None.
    """
    if shutil.which("afl-cov"):
        return await _run_afl_cov(job)
    return None


async def _run_afl_cov(job: Job) -> dict | None:
    src     = Path(job.workdir) / "src"
    out_dir = Path(job.workdir) / "output"
    cov_dir = Path(job.workdir) / "cov_report"
    cov_dir.mkdir(exist_ok=True)

    # find gcov target (built with --coverage)
    gcov_target = _find_coverage_target(src, suffix="_gcov")
    if not gcov_target:
        return None

    cmd = (
        f"afl-cov -d {shlex.quote(str(out_dir))} "
        f"--coverage-cmd 'cat AFL_FILE | {shlex.quote(str(gcov_target))}' "
        f"--code-dir {shlex.quote(str(src))} "
        f"--lcov-web-all "
        f"-o {shlex.quote(str(cov_dir))}"
    )
    proc = await asyncio.create_subprocess_shell(cmd, cwd=str(src),
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    await asyncio.wait_for(proc.wait(), timeout=300)

    if (cov_dir / "web" / "index.html").exists():
        return {"html_dir": str(cov_dir / "web")}
    return None


# ── Composite coverage report ─────────────────────────────────────────────────
async def full_coverage_report(job: Job) -> dict:
    """
    Collect all available coverage data and return a unified dict.
    Frontend shows whatever levels are available.
    """
    report: dict = {"job_id": job.id, "levels": {}}

    # Level 1: from job stats (always available after AFL++ run)
    if job.edges_found or job.bitmap_cvg:
        report["levels"]["bitmap"] = {
            "edges_found": job.edges_found,
            "edges_total": job.total_edges,
            "bitmap_cvg":  job.bitmap_cvg,
        }

    # Level 2: afl-showmap (if AFL++ available)
    if shutil.which("afl-showmap"):
        edge = await measure_edge_coverage(job)
        if edge:
            report["levels"]["edge"] = edge

    # Level 3: llvm-cov (if profiling target exists)
    llvm = await measure_llvm_coverage(job)
    if llvm:
        report["levels"]["source_llvm"] = llvm

    return report


# ── helpers ───────────────────────────────────────────────────────────────────
def _find_target(src: Path) -> Path | None:
    for name in ("fuzz_target", "build/fuzz_target"):
        p = src / name
        if p.exists() and p.stat().st_size > 0:
            return p
    return None


def _find_coverage_target(src: Path, suffix: str = "_cov") -> Path | None:
    for name in (f"fuzz_target{suffix}", "fuzz_target"):
        p = src / name
        if p.exists():
            return p
    return None


def _best_corpus(job: Job) -> Path | None:
    for p in [
        Path(job.workdir) / "ensemble_corpus",
        Path(job.workdir) / "corpus_min",
        Path(job.workdir) / "output" / "default" / "queue",
        Path(job.workdir) / "corpus",
    ]:
        if p.exists() and any(p.iterdir()):
            return p
    return None
