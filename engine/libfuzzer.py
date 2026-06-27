"""
libFuzzer runner — parses stdout in real time:
  #N INITED/NEW/REDUCE/pulse  cov: ft: corp: exec/s: rss:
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

_LINE_RE = re.compile(
    r"#(\d+)\s+(INITED|NEW|REDUCE|pulse|DONE|RELOAD)"
    r".*?cov:\s*(\d+)"
    r".*?corp:\s*(\d+)/(\S+)"
    r".*?exec/s:\s*(\d+)"
    r".*?rss:\s*(\d+)Mb",
    re.I,
)

_JOBS_LIST_PAYLOAD: Callable | None = None  # injected by main.py


class LibFuzzerRunner:
    def __init__(self, job: Job, broadcast: Callable[[dict], Awaitable]):
        self.job       = job
        self.broadcast = broadcast
        self._proc: subprocess.Popen | None = None
        self._known_crashes: set[str] = set()
        self._known_files:   set[str] = set()

    async def run(self):
        job = self.job
        await self._log("info", "engine: libFuzzer")

        try:
            await self._clone()
            await self._build()
            await self._start()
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

    # ── internals ──────────────────────────────────────────────────────────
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

        if src.exists() and any(src.iterdir()):
            await self._scan_fuzz_harnesses(src)

    async def _build(self):
        job = self.job
        src = Path(job.workdir) / "src"
        if not job.build_command:
            return
        san_list = job.sanitizers if job.sanitizers else ["address"]
        san = ",".join(san_list)
        # libFuzzer: CC must include -fsanitize=fuzzer-no-link so the
        # harness can link against the fuzzer engine at the final link step.
        import shutil as _sh, os as _os
        clang = _sh.which("clang") or "clang"
        clangpp = _sh.which("clang++") or "clang++"
        build_env = {**_os.environ,
                     "CC":  clang,
                     "CXX": clangpp,
                     "CFLAGS":   f"-fsanitize={san},fuzzer-no-link -O1 -g",
                     "CXXFLAGS": f"-fsanitize={san},fuzzer-no-link -O1 -g"}
        await self._log("info", f"[BUILD] CC={clang}  sanitizers: {san},fuzzer")
        await self._log("info", f"[BUILD] $ {job.build_command}")
        ret = await self._stream_cmd(job.build_command, cwd=str(src),
                                     label="BUILD", env=build_env)
        if ret != 0:
            await self._log("warn", f"[BUILD] failed (exit {ret})")
        else:
            await self._log("info", "[BUILD] successful ✓")

    async def _start(self):
        job = self.job
        src       = Path(job.workdir) / "src"
        out_dir   = Path(job.workdir) / "artifacts"
        corp_dir  = Path(job.workdir) / "corpus"
        corp_dir.mkdir(exist_ok=True)
        out_dir.mkdir(exist_ok=True)

        target = self._resolve_target(src)
        if not target:
            await self._log("warn", "target binary not found")
            job.status = "crashed"
            return

        timeout_arg = f"-max_total_time={job.duration}" if job.duration else ""
        dict_arg    = f"-dict={shlex.quote(job.dict_file)}" if job.dict_file else ""
        workers     = max(1, job.parallel_cores)

        cmd = (
            f"{shlex.quote(str(target))} {shlex.quote(str(corp_dir))} "
            f"-artifact_prefix={shlex.quote(str(out_dir))}/ "
            f"-print_final_stats=1 -close_fd_mask=1 "
            f"{timeout_arg} {dict_arg} "
            f"{f'-jobs={workers} -workers={workers}' if workers > 1 else ''}"
        )

        await self._log("info", f"starting libFuzzer — {workers} worker(s)")
        self._proc = subprocess.Popen(
            cmd, shell=True, cwd=str(src),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        job.status     = "running"
        job.started_at = time.time()
        job.save()
        await self._jobs_broadcast()

    async def _read_stdout(self):
        job  = self.job
        proc = self._proc
        if not proc or not proc.stdout:
            return

        loop = asyncio.get_event_loop()
        while job.status == "running":
            try:
                raw = await loop.run_in_executor(None, proc.stdout.readline)
                if not raw:
                    break
                line = raw.decode(errors="replace").rstrip()
                parsed = self._parse_line(line)
                if parsed:
                    job.exec_per_sec   = parsed["exec_per_sec"]
                    job.paths_found    = parsed["corpus_count"]
                    job.corpus_count   = parsed["corpus_count"]
                    job.runtime_sec    = int(time.time() - job.started_at)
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
                    elif parsed["event"] == "INITED":
                        await self._log("info", line)
                else:
                    if line:
                        level = _classify_lf_line(line)
                        await self._log(level, line)
            except Exception:
                break

    async def _watch_artifacts(self):
        job     = self.job
        out_dir = Path(job.workdir) / "artifacts"
        target  = self._resolve_target(Path(job.workdir) / "src")

        while job.status == "running":
            await asyncio.sleep(3)
            if not out_dir.exists() or not target:
                continue
            for f in out_dir.iterdir():
                if f.name.startswith("crash-") and f.name not in self._known_files:
                    self._known_files.add(f.name)
                    job.unique_crashes += 1
                    job.crashes = job.unique_crashes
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
                "type": "crash_triaged",
                "job_id": self.job.id,
                "data": report.to_dict(),
            })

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

        for dname in ("fuzz", "fuzzers", "fuzzing", "build/fuzz",
                       "tests/fuzz", "test/fuzz"):
            dpath = src / dname
            if dpath.is_dir():
                for f in sorted(dpath.iterdir()):
                    if f.is_file() and os.access(f, os.X_OK) and not f.suffix:
                        return f

        return None

    async def _scan_fuzz_harnesses(self, src: Path):
        await self._log("info", "[SCAN] Scanning for existing fuzz harnesses...")
        lf_files: list[Path] = []
        for ext in ("*.c", "*.cc", "*.cpp", "*.cxx"):
            for f in src.rglob(ext):
                try:
                    if b"LLVMFuzzerTestOneInput" in f.read_bytes():
                        lf_files.append(f.relative_to(src))
                except Exception:
                    pass
                if len(lf_files) > 20:
                    break
        fuzz_dirs = [
            name for name in ("fuzz", "fuzzing", "fuzzers", "tests/fuzz", "test/fuzz")
            if (src / name).is_dir()
        ]
        if not lf_files and not fuzz_dirs:
            await self._log("warn",
                "[SCAN] No libFuzzer harnesses found — project needs a custom "
                "LLVMFuzzerTestOneInput harness or it is a network daemon.")
            return
        for d in fuzz_dirs:
            await self._log("info", f"[SCAN] Fuzz directory: {d}/")
        for h in lf_files[:15]:
            await self._log("info", f"[SCAN] libFuzzer harness: {h}")
        await self._log("info",
            f"[SCAN] Found {len(lf_files)} harness(es). "
            "Set 'Fuzz Target Binary' to the compiled harness path.")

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
            "type": "log",
            "job_id": self.job.id,
            "data": {"ts": time.strftime("%H:%M:%S"), "level": level, "msg": msg},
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


def _classify_lf_line(line: str) -> str:
    low = line.lower()
    if any(k in low for k in ("error:", "crash", "asan", "ubsan", "signal")):
        return "crash"
    if "==error" in low:
        return "crash"
    if "timeout" in low:
        return "warn"
    return "info"


async def _shell(cmd: str, cwd: str = "/tmp") -> int:
    proc = await asyncio.create_subprocess_shell(
        cmd, cwd=cwd,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.communicate()
    return proc.returncode or 0
