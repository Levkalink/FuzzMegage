"""
Atheris engine — LibFuzzer-based Python fuzzing (https://github.com/google/atheris).

Install on server: pip install atheris

target_binary : path to Python harness relative to src/ (e.g. "harness.py")
                OR relative to fuzzpanel harnesses dir (e.g. "pycurl/harness.py")
build_command : optional pip install / setup (e.g. "pip install -e . atheris")
duration      : seconds; 0 = unlimited (-max_total_time)
parallel_cores: number of parallel fuzzing workers (-jobs / -workers)

Output format is identical to libFuzzer (atheris uses libFuzzer under the hood):
  #N INITED/NEW/REDUCE/pulse  cov: ft: corp: exec/s: rss:
Crashes: crash-<hash> and timeout-<hash> files in artifact dir.
"""

import asyncio
import os
import re
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Callable, Awaitable

from store import Job
from engine.triage import triage_crash

# Same regex as libFuzzer — atheris output is identical
_LINE_RE = re.compile(
    r"#(\d+)\s+(INITED|NEW|REDUCE|pulse|DONE|RELOAD)"
    r".*?cov:\s*(\d+)"
    r".*?corp:\s*(\d+)/(\S+)"
    r".*?exec/s:\s*(\d+)"
    r".*?rss:\s*(\d+)Mb",
    re.I,
)

# Harnesses bundled with FuzzPanel
_BUILTIN_HARNESSES = Path(__file__).parent.parent / "harnesses"


class AtherisRunner:
    def __init__(self, job: Job, broadcast: Callable[[dict], Awaitable]):
        self.job       = job
        self.broadcast = broadcast
        self._proc: subprocess.Popen | None = None
        self._known_crashes: set[str] = set()
        self._known_files:   set[str] = set()

    async def run(self):
        job = self.job
        await self._log("info", "engine: Atheris (libFuzzer for Python)")

        python = _find_python()
        if not python:
            await self._log("warn", "python3 not found — install python3")
            job.status = "crashed"
            job.save()
            return

        # Check atheris is installed
        check = await asyncio.create_subprocess_shell(
            f"{python} -c 'import atheris'",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await check.wait()
        if check.returncode != 0:
            await self._log("warn",
                "atheris not installed — run: pip install atheris  "
                "(needs clang + libFuzzer: apt-get install clang)")
            job.status = "crashed"
            job.save()
            return

        try:
            await self._clone()
            await self._build(python)
            await self._start(python)
            await asyncio.gather(
                self._read_stdout(),
                self._watch_artifacts(),
                self._wait(),
            )
        except asyncio.CancelledError:
            pass
        except Exception as e:
            await self._log("warn", f"runner error: {e}")
            job.status = "crashed"
        finally:
            self._kill()
            job.stopped_at = time.time()
            if job.status == "running":
                job.status = "stopped"
            job.save()
            await self._jobs_broadcast()

    async def stop(self):
        self._kill()

    # ── clone ──────────────────────────────────────────────────────────────
    async def _clone(self):
        job = self.job
        src = Path(job.workdir) / "src"
        src.mkdir(exist_ok=True)
        if job.source_type == "git" and job.source:
            await self._log("info", f"[CLONE] git clone --depth 1 {job.source}")
            ret = await self._stream_cmd(
                f"git clone --depth 1 {shlex.quote(job.source)} {shlex.quote(str(src))}",
                cwd="/tmp", label="CLONE",
            )
            if ret != 0:
                await self._log("warn", f"[CLONE] failed (exit {ret})")
            else:
                await self._log("info", "[CLONE] done ✓")
                await self._scan_atheris_harnesses(src)
        elif job.source_type == "path" and job.source:
            await self._log("info", f"[CLONE] using local path {job.source}")

    # ── build / pip install ────────────────────────────────────────────────
    async def _build(self, python: str):
        job = self.job
        src = Path(job.workdir) / "src"

        if job.build_command:
            await self._log("info", f"[SETUP] {job.build_command}")
            ret = await self._stream_cmd(
                job.build_command, cwd=str(src), label="SETUP",
            )
            if ret != 0:
                await self._log("warn", f"[SETUP] failed (exit {ret})")
            else:
                await self._log("info", "[SETUP] done ✓")
            return

        # Default: install package in-place + ensure atheris is present
        if (src / "setup.py").exists() or (src / "pyproject.toml").exists():
            await self._log("info", "[SETUP] pip install -e . atheris")
            ret = await self._stream_cmd(
                f"{python} -m pip install -e . atheris",
                cwd=str(src), label="SETUP",
            )
            if ret != 0:
                await self._log("warn", f"[SETUP] pip install failed (exit {ret})")
            else:
                await self._log("info", "[SETUP] installed ✓")
        elif (src / "requirements.txt").exists():
            await self._log("info", "[SETUP] pip install -r requirements.txt atheris")
            await self._stream_cmd(
                f"{python} -m pip install -r requirements.txt atheris",
                cwd=str(src), label="SETUP",
            )

    # ── start ──────────────────────────────────────────────────────────────
    async def _start(self, python: str):
        job = self.job
        src      = Path(job.workdir) / "src"
        out_dir  = Path(job.workdir) / "artifacts"
        corp_dir = Path(job.workdir) / "corpus"
        corp_dir.mkdir(exist_ok=True)
        out_dir.mkdir(exist_ok=True)

        harness = self._resolve_harness(src)
        if not harness:
            await self._log("warn",
                "Python harness not found. Set 'Fuzz Target Binary' to the "
                ".py harness file, or pick from: "
                + ", ".join(p.name for p in _BUILTIN_HARNESSES.iterdir()
                            if (p / "harness.py").exists()))
            job.status = "crashed"
            return

        await self._log("info", f"[FUZZ] harness: {harness}")

        workers  = max(1, job.parallel_cores)
        time_arg = f"-max_total_time={job.duration}" if job.duration else ""

        # atheris accepts libFuzzer flags after the harness script
        cmd = (
            f"{python} {shlex.quote(str(harness))} "
            f"{shlex.quote(str(corp_dir))} "
            f"-artifact_prefix={shlex.quote(str(out_dir))}/ "
            f"-print_final_stats=1 "
            f"{time_arg} "
            f"{f'-jobs={workers} -workers={workers}' if workers > 1 else ''}"
        )
        await self._log("info", f"[FUZZ] {cmd}")

        # ASAN + atheris: set LD_PRELOAD to clang ASAN runtime
        env = {**os.environ}
        if "address" in (job.sanitizers or []):
            asan_rt = _find_asan_rt()
            if asan_rt:
                env["LD_PRELOAD"] = asan_rt
                await self._log("info", f"[FUZZ] LD_PRELOAD={asan_rt}")
            env["ASAN_OPTIONS"] = (
                "detect_leaks=0:abort_on_error=1:"
                "allocator_may_return_null=1"
            )

        self._proc = subprocess.Popen(
            cmd, shell=True, cwd=str(src),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True, env=env,
        )
        job.status     = "running"
        job.started_at = time.time()
        job.save()
        await self._jobs_broadcast()

    # ── read output ────────────────────────────────────────────────────────
    async def _read_stdout(self):
        job  = self.job
        proc = self._proc
        if not proc or not proc.stdout:
            return
        log_path = Path(job.workdir) / "fuzz.log"
        loop = asyncio.get_event_loop()

        with open(log_path, "a") as lf:
            while job.status == "running":
                try:
                    raw = await loop.run_in_executor(None, proc.stdout.readline)
                    if not raw:
                        break
                    line = raw.decode(errors="replace").rstrip()
                    if not line:
                        continue
                    lf.write(line + "\n")

                    parsed = self._parse_line(line)
                    if parsed:
                        job.exec_per_sec  = parsed["exec_per_sec"]
                        job.paths_found   = parsed["corpus_count"]
                        job.corpus_count  = parsed["corpus_count"]
                        job.runtime_sec   = int(time.time() - job.started_at)
                        job.save()
                        await self.broadcast({
                            "type": "job_stats",
                            "job_id": job.id,
                            "data": {
                                "exec_per_sec":   job.exec_per_sec,
                                "paths_found":    job.paths_found,
                                "unique_crashes": job.unique_crashes,
                                "corpus_count":   job.corpus_count,
                                "stability":      "—",
                                "bitmap_cvg":     "—",
                                "edges_found":    parsed.get("cov", 0),
                                "runtime_sec":    job.runtime_sec,
                            },
                        })
                        if parsed["event"] in ("NEW", "REDUCE"):
                            await self._log("path", line)
                        else:
                            await self._log("info", line)
                    else:
                        if line:
                            level = _classify_line(line)
                            await self._log(level, line)
                except Exception:
                    break

    # ── watch artifact dir for crash-* files ──────────────────────────────
    async def _watch_artifacts(self):
        job     = self.job
        out_dir = Path(job.workdir) / "artifacts"
        src     = Path(job.workdir) / "src"
        harness = self._resolve_harness(src)

        while job.status == "running":
            await asyncio.sleep(3)
            if not out_dir.exists():
                continue
            for f in out_dir.iterdir():
                if (f.name.startswith("crash-") or f.name.startswith("timeout-")) \
                        and f.name not in self._known_files:
                    self._known_files.add(f.name)
                    job.unique_crashes += 1
                    job.crashes = job.unique_crashes
                    asyncio.create_task(
                        self._triage_one(f, str(harness) if harness else "")
                    )

    async def _triage_one(self, crash_file: Path, harness: str):
        try:
            report = await triage_crash(
                crash_file, harness,
                self.job.id, self.job.workdir,
                self._known_crashes,
            )
        except Exception:
            return
        if report:
            await self._log(
                "crash",
                f"CRASH [{report.severity}] {report.error_type}: {report.summary[:80]}",
            )
            await self.broadcast({
                "type":   "crash_triaged",
                "job_id": self.job.id,
                "data":   report.to_dict(),
            })

    # ── wait ───────────────────────────────────────────────────────────────
    async def _wait(self):
        job = self.job
        while job.status == "running":
            if self._proc and self._proc.poll() is not None:
                break
            await asyncio.sleep(1)

    def _kill(self):
        if self._proc and self._proc.poll() is None:
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
            except Exception:
                self._proc.terminate()

    # ── resolve harness ────────────────────────────────────────────────────
    def _resolve_harness(self, src: Path) -> Path | None:
        spec = (self.job.target_binary or "").strip()
        if not spec:
            return None

        # 1. Absolute path
        p = Path(spec)
        if p.is_absolute() and p.exists():
            return p

        # 2. Relative to src/
        p = src / spec
        if p.exists():
            return p

        # 3. Built-in harness library  e.g. "pycurl/harness.py" or "pycurl"
        p = _BUILTIN_HARNESSES / spec
        if p.exists() and p.suffix == ".py":
            return p
        p2 = _BUILTIN_HARNESSES / spec / "harness.py"
        if p2.exists():
            return p2

        # 4. Any .py file named harness.py in src/
        for candidate in (src / "harness.py", src / "fuzz.py", src / "fuzzer.py"):
            if candidate.exists():
                return candidate

        return None

    # ── scan for atheris harnesses ─────────────────────────────────────────
    async def _scan_atheris_harnesses(self, src: Path):
        await self._log("info", "[SCAN] Scanning for atheris harnesses...")
        found: list[Path] = []
        for f in src.rglob("*.py"):
            try:
                text = f.read_text(errors="replace")
                if "atheris" in text and "FuzzedDataProvider" in text:
                    found.append(f.relative_to(src))
            except Exception:
                pass
            if len(found) > 20:
                break

        # Also list built-in harnesses
        builtin = [
            str(d.name) for d in _BUILTIN_HARNESSES.iterdir()
            if (d / "harness.py").exists()
        ] if _BUILTIN_HARNESSES.exists() else []

        if not found and not builtin:
            await self._log("warn",
                "[SCAN] No atheris harnesses found in repo. "
                "Set 'Fuzz Target Binary' to a .py file using atheris.Fuzz().")
            return

        for h in found[:10]:
            await self._log("info", f"[SCAN] atheris harness: {h}")

        if builtin:
            await self._log("info",
                f"[SCAN] Built-in harnesses available: {', '.join(builtin)} "
                "— set Target Binary to e.g. 'pycurl' to use bundled harness")

    # ── helpers ────────────────────────────────────────────────────────────
    @staticmethod
    def _parse_line(line: str) -> dict | None:
        m = _LINE_RE.search(line)
        if not m:
            return None
        return {
            "run":          int(m.group(1)),
            "event":        m.group(2).upper(),
            "cov":          int(m.group(3)),
            "corpus_count": int(m.group(4)),
            "exec_per_sec": int(m.group(6)),
            "rss_mb":       int(m.group(7)),
        }

    async def _log(self, level: str, msg: str):
        await self.broadcast({
            "type":   "log",
            "job_id": self.job.id,
            "data":   {"ts": time.strftime("%H:%M:%S"), "level": level, "msg": msg},
        })

    async def _stream_cmd(self, cmd: str, cwd: str, label: str,
                          env: dict | None = None) -> int:
        log_path = Path(self.job.workdir) / "fuzz.log"
        proc = await asyncio.create_subprocess_shell(
            cmd, cwd=cwd, env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        with open(log_path, "a") as lf:
            lf.write(f"\n=== {label}: {cmd[:120]} ===\n")
            async for raw in proc.stdout:
                line = raw.decode(errors="replace").rstrip()
                if not line:
                    continue
                lf.write(line + "\n")
                low = line.lower()
                level = (
                    "warn" if any(k in low for k in
                        ("error:", "fatal:", "cannot", "no such file",
                         "permission denied", "failed"))
                    else "info"
                )
                await self._log(level, f"[{label}] {line}")
        await proc.wait()
        return proc.returncode or 0

    async def _jobs_broadcast(self):
        from engine.afl import _jobs_list_payload
        await self.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})


# ── utils ──────────────────────────────────────────────────────────────────

def _find_python() -> str | None:
    return shutil.which("python3") or shutil.which("python")


def _find_asan_rt() -> str | None:
    """Locate the clang ASan runtime shared object for LD_PRELOAD."""
    import glob
    patterns = [
        "/usr/lib/llvm-*/lib/clang/*/lib/linux/libclang_rt.asan-x86_64.so",
        "/usr/lib/x86_64-linux-gnu/libasan.so*",
        "/usr/lib/libasan.so*",
    ]
    for pat in patterns:
        matches = glob.glob(pat)
        if matches:
            return sorted(matches)[-1]
    return None


def _classify_line(line: str) -> str:
    low = line.lower()
    if any(k in low for k in ("error:", "crash", "asan", "signal", "==error")):
        return "crash"
    if "traceback" in low or "exception" in low or "raise" in low:
        return "crash"
    if "timeout" in low or "warning" in low:
        return "warn"
    return "info"
