"""
Honggfuzz runner.
Parses stderr blocks that honggfuzz emits every second:
    Iterations: 12345 [12.3k]
    Speed:      1543/sec [avg: 1234]
    Crashes:    2 [unique: 1, verifiable: 1]
    Corpus:     45 files [1.2MB]
    Coverage:   edge: 2341/65536 [3%], cmp: 12345
"""

import asyncio
import os
import re
import shlex
import signal
import subprocess
import time
from pathlib import Path
from typing import Callable, Awaitable

from store import Job
from engine.triage import triage_crash

# Regexes for honggfuzz stderr output
_ITER_RE    = re.compile(r"Iterations:\s*([\d,]+)")
_SPEED_RE   = re.compile(r"Speed:\s*([\d,]+)/sec")
_CRASH_RE   = re.compile(r"Crashes:\s*(\d+)\s*\[unique:\s*(\d+)")
_CORPUS_RE  = re.compile(r"Corpus:\s*(\d+)\s*files")
_COV_RE     = re.compile(r"Coverage:\s*edge:\s*(\d+)/(\d+)")


class HonggfuzzRunner:
    def __init__(self, job: Job, broadcast: Callable[[dict], Awaitable]):
        self.job       = job
        self.broadcast = broadcast
        self._proc:   subprocess.Popen | None = None
        self._known_crashes: set[str]  = set()
        self._known_files:   set[str]  = set()

    # ── public ─────────────────────────────────────────────────────────────
    async def run(self):
        job = self.job
        await self._log("info", "engine: Honggfuzz")

        try:
            await self._clone()
            await self._build()
            await self._start()
            await asyncio.gather(
                self._read_stderr(),
                self._watch_crashes(),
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

    # ── clone ───────────────────────────────────────────────────────────────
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

    # ── build ───────────────────────────────────────────────────────────────
    async def _build(self):
        job = self.job
        src = Path(job.workdir) / "src"
        if not job.build_command:
            return
        import shutil as _sh, os as _os
        san_list = job.sanitizers if job.sanitizers else ["address"]
        san = ",".join(san_list)
        hfcc = _sh.which("hfuzz-clang") or "clang"
        hfcxx = _sh.which("hfuzz-clang++") or "clang++"
        build_env = {**_os.environ,
                     "CC": hfcc, "CXX": hfcxx,
                     "CFLAGS":   f"-fsanitize={san} -O1 -g",
                     "CXXFLAGS": f"-fsanitize={san} -O1 -g"}
        await self._log("info", f"[BUILD] CC={hfcc}  sanitizers: {san}")
        await self._log("info", f"[BUILD] $ {job.build_command}")
        ret = await self._stream_cmd(job.build_command, cwd=str(src),
                                     label="BUILD", env=build_env)
        if ret != 0:
            await self._log("warn", f"[BUILD] failed (exit {ret})")
        else:
            await self._log("info", "[BUILD] successful ✓")

    # ── start ───────────────────────────────────────────────────────────────
    async def _start(self):
        job = self.job
        src       = Path(job.workdir) / "src"
        corp_dir  = self._prepare_corpus()
        out_dir   = Path(job.workdir) / "hfuzz_output"
        out_dir.mkdir(exist_ok=True)
        target = self._resolve_target(src)

        if not target:
            await self._log("warn", "target binary not found")
            job.status = "crashed"
            return

        threads  = max(1, job.parallel_cores)
        timeout  = f"--run_time {job.duration}" if job.duration else ""
        dict_arg = f"--dict {shlex.quote(job.dict_file)}" if job.dict_file else ""

        cmd = (
            f"honggfuzz -i {shlex.quote(str(corp_dir))} "
            f"-W {shlex.quote(str(out_dir))} "
            f"-n {threads} {timeout} {dict_arg} "
            f"--sanitizers "
            f"-- {shlex.quote(str(target))} ___FILE___"
        )
        await self._log("info", f"starting honggfuzz — {threads} thread(s)")

        self._proc = subprocess.Popen(
            cmd, shell=True, cwd=str(src),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        job.status     = "running"
        job.started_at = time.time()
        job.save()
        await self._jobs_broadcast()

    # ── parse stderr ────────────────────────────────────────────────────────
    async def _read_stderr(self):
        job  = self.job
        proc = self._proc
        if not proc or not proc.stderr:
            return

        block: list[str] = []
        loop = asyncio.get_event_loop()

        while job.status == "running":
            try:
                raw = await loop.run_in_executor(None, proc.stderr.readline)
                if not raw:
                    break
                line = raw.decode(errors="replace").rstrip()

                # honggfuzz prints separator lines between blocks
                if "=====" in line or "-----" in line:
                    if block:
                        self._apply_block("\n".join(block))
                        block = []
                    continue

                block.append(line)

                # Forward crash lines immediately
                low = line.lower()
                if any(k in low for k in ("crash", "asan", "signal", "abort")):
                    await self._log("crash", line)
                elif "new_best" in low or "new coverage" in low:
                    await self._log("path", line)

            except Exception:
                break

    def _apply_block(self, text: str):
        job = self.job

        m = _ITER_RE.search(text)
        if m:
            job.runtime_sec = int(time.time() - job.started_at)

        m = _SPEED_RE.search(text)
        if m:
            job.exec_per_sec = float(m.group(1).replace(",", ""))

        m = _CRASH_RE.search(text)
        if m:
            job.unique_crashes = int(m.group(2))
            job.crashes        = job.unique_crashes

        m = _CORPUS_RE.search(text)
        if m:
            job.corpus_count = int(m.group(1))
            job.paths_found  = int(m.group(1))

        m = _COV_RE.search(text)
        if m:
            edges = int(m.group(1)); total = int(m.group(2))
            job.edges_found = edges
            job.total_edges = total
            job.bitmap_cvg  = round(edges / total * 100, 2) if total else 0.0

        # broadcast stats
        asyncio.create_task(self._emit_stats())

    async def _emit_stats(self):
        job = self.job
        job.save()
        await self.broadcast({
            "type":   "job_stats",
            "job_id": job.id,
            "data": {
                "exec_per_sec":   round(job.exec_per_sec),
                "paths_found":    job.paths_found,
                "unique_crashes": job.unique_crashes,
                "unique_hangs":   job.unique_hangs,
                "corpus_count":   job.corpus_count,
                "stability":      "—",
                "bitmap_cvg":     f"{job.bitmap_cvg:.2f}",
                "edges_found":    job.edges_found,
                "total_edges":    job.total_edges,
                "cycles_done":    0,
                "cycles_wo_finds":0,
                "pending_favs":   0,
                "runtime_sec":    job.runtime_sec,
            },
        })
        await self._jobs_broadcast()

    # ── watch crashes ────────────────────────────────────────────────────────
    async def _watch_crashes(self):
        """
        Honggfuzz names crashes: SIGABRT.PC.xxxx.STACK.hashXXXX...
        Uniqueness is encoded in the STACK.hash part — use that for dedup.
        """
        job    = self.job
        target = self._resolve_target(Path(job.workdir) / "src")
        if not target:
            return

        # honggfuzz writes crashes to the working dir or -W dir
        watch_dirs = [
            Path(job.workdir) / "hfuzz_output",
            Path(job.workdir) / "src",
        ]

        while job.status == "running":
            await asyncio.sleep(3)
            for d in watch_dirs:
                if not d.exists():
                    continue
                for f in d.iterdir():
                    if f.name.startswith("SIG") and f.name not in self._known_files:
                        self._known_files.add(f.name)
                        asyncio.create_task(
                            self._triage_one(f, str(target))
                        )

    async def _triage_one(self, crash_file: Path, target: str):
        try:
            report = await triage_crash(
                crash_file, target,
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

    # ── wait ─────────────────────────────────────────────────────────────────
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

    # ── helpers ──────────────────────────────────────────────────────────────
    def _prepare_corpus(self) -> Path:
        job = self.job
        d   = Path(job.corpus_dir) if job.corpus_dir and Path(job.corpus_dir).is_dir() \
              else Path(job.workdir) / "corpus"
        d.mkdir(exist_ok=True)
        if not any(d.iterdir()):
            (d / "seed0").write_bytes(b"\x00")
        return d

    def _resolve_target(self, src: Path) -> Path | None:
        job = self.job

        for p in [
            Path(job.target_binary) if job.target_binary else None,
            src / job.target_binary if job.target_binary else None,
        ]:
            if p and p.exists() and os.access(p, os.X_OK):
                return p

        for rel in ("fuzz_target", "fuzzer", "fuzz"):
            p = src / rel
            if p.exists() and os.access(p, os.X_OK):
                return p

        if job.target_binary:
            basename = Path(job.target_binary).name
            for f in sorted(src.rglob(basename)):
                if f.is_file() and os.access(f, os.X_OK):
                    return f

        for dname in ("fuzz", "fuzzers", "fuzzing", "tests/fuzz", "test/fuzz"):
            dpath = src / dname
            if dpath.is_dir():
                for f in sorted(dpath.iterdir()):
                    if f.is_file() and os.access(f, os.X_OK) and not f.suffix:
                        return f

        return None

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
                        ("error:", "fatal:", "undefined reference", "cannot find",
                         "no such file", "permission denied", "failed"))
                    else "info"
                )
                await self._log(level, f"[{label}] {line}")
        await proc.wait()
        return proc.returncode or 0

    async def _jobs_broadcast(self):
        from engine.afl import _jobs_list_payload
        await self.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})


async def _shell(cmd: str, cwd: str = "/tmp") -> int:
    proc = await asyncio.create_subprocess_shell(
        cmd, cwd=cwd,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.communicate()
    return proc.returncode or 0
