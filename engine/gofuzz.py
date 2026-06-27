"""
Go native fuzzer — `go test -fuzz=FuncName` (requires Go 1.18+).

target_binary : fuzz function name, optionally with package path
                e.g.  "FuzzParse"  or  "FuzzParse ./parser"
build_command : optional pre-fuzz setup (go get -d ./..., go generate, etc.)
duration      : seconds; 0 = unlimited
parallel_cores: -parallel=N (goroutines per package)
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

# go test -fuzz output:
#   fuzz: elapsed: 3s, execs: 14534 (4844/sec), new interesting: 12 (total: 102)
_STAT_RE = re.compile(
    r"elapsed:\s*(\d+)s"
    r".*?execs:\s*([\d,]+)\s*\(([\d,]+)/sec\)"
    r".*?new interesting:\s*(\d+)\s*\(total:\s*(\d+)\)",
    re.I,
)
# Crash lines:
#   Failing input written to testdata/fuzz/FuzzXxx/hashvalue
_INPUT_RE = re.compile(r"Failing input written to (.+)")
_FAIL_RE  = re.compile(r"--- FAIL: (Fuzz\w+)")


class GoFuzzRunner:
    def __init__(self, job: Job, broadcast: Callable[[dict], Awaitable]):
        self.job        = job
        self.broadcast  = broadcast
        self._proc: subprocess.Popen | None = None
        self._known_crashes: set[str] = set()

    async def run(self):
        job = self.job
        await self._log("info", "engine: Go native fuzzer (go test -fuzz)")

        go_bin = _find_go()
        if not go_bin:
            await self._log("warn",
                "go binary not found — install Go 1.18+ "
                "(apt-get install golang-go  or  snap install go --classic)")
            job.status = "crashed"
            job.save()
            return

        try:
            await self._clone()
            await self._setup(go_bin)
            await self._start(go_bin)
            await asyncio.gather(
                self._read_output(),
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
                await self._scan_fuzz_funcs(src)

    # ── setup (go get) ─────────────────────────────────────────────────────
    async def _setup(self, go_bin: str):
        job = self.job
        src = Path(job.workdir) / "src"
        if not src.exists():
            return

        if job.build_command:
            await self._log("info", f"[SETUP] {job.build_command}")
            ret = await self._stream_cmd(
                job.build_command, cwd=str(src), label="SETUP",
                env={**os.environ, "GOPATH": str(Path(job.workdir) / "gopath")},
            )
            if ret != 0:
                await self._log("warn", f"[SETUP] failed (exit {ret})")
            return

        # Default: download dependencies
        if (src / "go.mod").exists():
            await self._log("info", "[SETUP] go mod download")
            ret = await self._stream_cmd(
                f"{go_bin} mod download",
                cwd=str(src), label="SETUP",
                env={**os.environ, "GOPATH": str(Path(job.workdir) / "gopath")},
            )
            if ret != 0:
                await self._log("warn", f"[SETUP] go mod download failed (exit {ret})")
            else:
                await self._log("info", "[SETUP] dependencies downloaded ✓")

    # ── start ──────────────────────────────────────────────────────────────
    async def _start(self, go_bin: str):
        job = self.job
        src = Path(job.workdir) / "src"

        # Parse "FuzzXxx ./pkg/path" from target_binary
        spec   = (job.target_binary or "").strip()
        parts  = spec.split(None, 1)
        fuzz_fn  = parts[0] if parts else ""
        pkg_path = parts[1] if len(parts) > 1 else "./..."

        if not fuzz_fn or not fuzz_fn.startswith("Fuzz"):
            await self._log("warn",
                "target_binary must be a Go fuzz function name starting with 'Fuzz', "
                "e.g.  'FuzzParse'  or  'FuzzParse ./parser'")
            job.status = "crashed"
            return

        workers  = max(1, job.parallel_cores)
        time_arg = f"-fuzztime={job.duration}s" if job.duration else "-fuzztime=0"
        corp_arg = ""
        if job.corpus_dir and Path(job.corpus_dir).is_dir():
            corp_arg = f"-test.fuzzcachedir={shlex.quote(job.corpus_dir)}"

        cmd = (
            f"{go_bin} test -fuzz={shlex.quote(fuzz_fn)} "
            f"{time_arg} "
            f"-parallel={workers} "
            f"{corp_arg} "
            f"-v {pkg_path}"
        )

        await self._log("info", f"[FUZZ] {fuzz_fn} in {pkg_path}, workers={workers}")
        await self._log("info", f"[FUZZ] {cmd}")

        gopath = str(Path(job.workdir) / "gopath")
        env = {**os.environ, "GOPATH": gopath}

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
    async def _read_output(self):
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

                    # Stats line
                    m = _STAT_RE.search(line)
                    if m:
                        elapsed     = int(m.group(1))
                        execs       = int(m.group(2).replace(",", ""))
                        exec_sec    = int(m.group(3).replace(",", ""))
                        interesting = int(m.group(4))
                        total       = int(m.group(5))
                        job.exec_per_sec  = float(exec_sec)
                        job.paths_found   = interesting
                        job.corpus_count  = total
                        job.runtime_sec   = elapsed
                        job.save()
                        await self.broadcast({
                            "type":   "job_stats",
                            "job_id": job.id,
                            "data": {
                                "exec_per_sec":   exec_sec,
                                "paths_found":    interesting,
                                "unique_crashes": job.unique_crashes,
                                "corpus_count":   total,
                                "stability":      "—",
                                "bitmap_cvg":     "—",
                                "edges_found":    total,
                                "runtime_sec":    elapsed,
                            },
                        })
                        await self._log("info", line)
                        continue

                    # Crash input file
                    m = _INPUT_RE.search(line)
                    if m:
                        crash_path = m.group(1).strip()
                        await self._log("crash", f"CRASH input: {crash_path}")
                        job.unique_crashes += 1
                        job.crashes = job.unique_crashes
                        # save as a CrashReport stub
                        asyncio.create_task(
                            self._record_crash(crash_path)
                        )
                        continue

                    # FAIL line
                    if _FAIL_RE.search(line):
                        await self._log("crash", line)
                        continue

                    low = line.lower()
                    level = (
                        "crash" if "panic" in low or "--- fail" in low
                        else "warn"  if any(k in low for k in
                            ("error", "fatal", "undefined", "cannot", "failed"))
                        else "info"
                    )
                    await self._log(level, line)

                except Exception:
                    break

    async def _record_crash(self, crash_path: str):
        """Save a minimal CrashReport for the Go crash input file."""
        from store import CrashReport
        job  = self.job
        path = Path(crash_path)
        if not path.is_absolute():
            path = Path(job.workdir) / "src" / crash_path
        if not path.exists():
            return
        key = str(path)
        if key in self._known_crashes:
            return
        self._known_crashes.add(key)

        data = path.read_bytes()[:4096]
        report = CrashReport(
            id=path.name,
            job_id=job.id,
            filename=path.name,
            crash_type="Go fuzz failure",
            error_type="FAIL",
            severity="medium",
            summary=f"Go fuzz: {path.name}",
            raw_output=data.decode(errors="replace")[:2048],
            stack_hash=path.name[:16],
            triaged=True,
        )
        report.save(job.workdir)
        await self.broadcast({
            "type":   "crash_triaged",
            "job_id": job.id,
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

    # ── scan for fuzz functions ────────────────────────────────────────────
    async def _scan_fuzz_funcs(self, src: Path):
        await self._log("info", "[SCAN] Scanning for Go fuzz functions (Fuzz*)...")
        found: list[str] = []
        for f in src.rglob("*_test.go"):
            try:
                text = f.read_text(errors="replace")
                for line in text.splitlines():
                    if line.startswith("func Fuzz") and "(" in line:
                        fn = line.split("(")[0].replace("func ", "").strip()
                        pkg = str(f.parent.relative_to(src))
                        found.append(f"{fn} ./{pkg}")
            except Exception:
                pass
            if len(found) > 30:
                break

        if not found:
            await self._log("warn",
                "[SCAN] No Go fuzz functions found (*_test.go with func FuzzXxx). "
                "Project may not have Go 1.18+ fuzz harnesses yet.")
            return
        for f in found[:20]:
            await self._log("info", f"[SCAN] Go fuzz: {f}")
        await self._log("info",
            f"[SCAN] Found {len(found)} fuzz function(s). "
            "Copy one into 'Fuzz Target Binary', e.g.: FuzzParse ./parser")

    # ── helpers ────────────────────────────────────────────────────────────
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


def _find_go() -> str | None:
    import shutil
    return shutil.which("go") or shutil.which("go1.21") or shutil.which("go1.22")
