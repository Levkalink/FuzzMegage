"""
AFL++ runner — full lifecycle:
  clone → build → parallel afl-fuzz (1 master + N-1 slaves)
  → monitor fuzzer_stats → detect stalls → triage crashes → optional afl-cmin
"""

import asyncio
import csv
import io
import os
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Callable, Awaitable

from store import Job, CrashReport, load_crashes, crashes_to_list
from engine.triage import triage_crash

# ── Stall thresholds ───────────────────────────────────────────────────────
STALL_TIME_WO_FINDS   = 3600   # seconds without new paths
STALL_CYCLES_WO_FINDS = 100    # cycles without new paths
STALL_EXEC_DROP       = 0.30   # 30% exec/s drop over last 5 samples


class AFLRunner:
    def __init__(self, job: Job, broadcast: Callable[[dict], Awaitable]):
        self.job       = job
        self.broadcast = broadcast
        self._procs: dict[str, subprocess.Popen] = {}   # name → process
        self._known_crashes: set[str] = set()            # stack hashes seen
        self._exec_history: list[float] = []             # for stall detection
        self._known_crash_files: set[str] = set()        # filenames already seen

    # ── public entry point ─────────────────────────────────────────────────
    async def run(self):
        job = self.job
        await self._log("info", f"job started — engine: {job.engine}")

        try:
            # load existing crash hashes if resuming
            for cr in load_crashes(job):
                self._known_crashes.add(cr.stack_hash)

            await self._step_clone()
            await self._step_build()
            await self._step_start_fuzzers()

            # start monitors
            await asyncio.gather(
                self._monitor_stats(),
                self._watch_crashes(),
                self._wait_for_exit(),
            )
        except asyncio.CancelledError:
            pass
        except Exception as e:
            await self._log("warn", f"runner error: {e}")
            job.status = "crashed"
        finally:
            await self._stop_all("stopped" if job.status == "running" else job.status)

    async def stop(self):
        await self._stop_all("stopped")

    # ── step 0: scan for existing harnesses ───────────────────────────────
    async def _scan_fuzz_harnesses(self, src: Path):
        """After clone: detect existing fuzz harnesses and report in logs."""
        await self._log("info", "[SCAN] Scanning for existing fuzz harnesses...")

        lf_files: list[Path] = []
        afl_files: list[Path] = []
        for ext in ("*.c", "*.cc", "*.cpp", "*.cxx"):
            for f in src.rglob(ext):
                try:
                    data = f.read_bytes()
                    if b"LLVMFuzzerTestOneInput" in data:
                        lf_files.append(f.relative_to(src))
                    elif b"__AFL_LOOP" in data or b"__AFL_FUZZ_INIT" in data:
                        afl_files.append(f.relative_to(src))
                except Exception:
                    pass
                if len(lf_files) + len(afl_files) > 30:
                    break

        fuzz_dirs = [
            name for name in ("fuzz", "fuzzing", "fuzzers",
                               "tests/fuzz", "test/fuzz", "src/tools/fuzzing")
            if (src / name).is_dir()
        ]
        oss_fuzz_build = (src / "build.sh").exists()

        if not lf_files and not afl_files and not fuzz_dirs:
            await self._log("warn",
                "[SCAN] No built-in fuzz harnesses found. "
                "This target likely needs a custom harness written manually "
                "(especially network daemons like sshd, postgres, haproxy).")
            return

        if oss_fuzz_build:
            await self._log("info", "[SCAN] build.sh found — possible OSS-Fuzz target")
        for d in fuzz_dirs:
            await self._log("info", f"[SCAN] Fuzz directory: {d}/")
        for h in lf_files[:15]:
            await self._log("info", f"[SCAN] libFuzzer harness: {h}")
        for h in afl_files[:5]:
            await self._log("info", f"[SCAN] AFL++ persistent: {h}")
        await self._log("info",
            f"[SCAN] Found {len(lf_files)} libFuzzer + {len(afl_files)} AFL++ harness(es). "
            "Set 'Fuzz Target Binary' to the compiled harness path.")

    # ── step 1: clone / copy source ───────────────────────────────────────
    async def _step_clone(self):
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
                await self._log("warn", f"[CLONE] git clone failed (exit {ret})")
            else:
                await self._log("info", "[CLONE] done ✓")
        elif job.source_type == "path" and job.source and Path(job.source).exists():
            await self._log("info", f"[CLONE] copying from {job.source}")
            await _shell(f"cp -r {shlex.quote(job.source)}/. {shlex.quote(str(src))}/")
            await self._log("info", "[CLONE] done ✓")
        else:
            await self._log("info", "[CLONE] no source specified — skipping")

        # After clone: scan for known fuzz harnesses and suggest them
        if src.exists() and any(src.iterdir()):
            await self._scan_fuzz_harnesses(src)

    # ── step 2: build ─────────────────────────────────────────────────────
    async def _step_build(self):
        job = self.job
        src = Path(job.workdir) / "src"

        if not job.build_command:
            await self._log("info", "[BUILD] no build command — skipping")
            return

        san_list = job.sanitizers if job.sanitizers else ["address"]
        san_str  = ", ".join(san_list)

        # AFL++ recommended: use AFL_USE_* env vars, not raw CFLAGS sanitizer flags.
        # This ensures AFL++ instrumentation and sanitizer interact correctly.
        build_env = {**os.environ}
        build_env["CC"]  = shutil.which("afl-clang-fast")  or "clang"
        build_env["CXX"] = shutil.which("afl-clang-fast++") or "clang++"
        build_env["AFL_SKIP_CPUFREQ"] = "1"
        build_env["CFLAGS"]   = "-O1 -g"
        build_env["CXXFLAGS"] = "-O1 -g"
        if "address"   in san_list: build_env["AFL_USE_ASAN"]  = "1"
        if "undefined" in san_list: build_env["AFL_USE_UBSAN"] = "1"
        if "memory"    in san_list: build_env["AFL_USE_MSAN"]  = "1"
        if "thread"    in san_list: build_env["AFL_USE_TSAN"]  = "1"

        await self._log("info", f"[BUILD] CC={build_env['CC']}  sanitizers: {san_str}")
        await self._log("info", f"[BUILD] $ {job.build_command}")

        ret = await self._stream_cmd(job.build_command, cwd=str(src),
                                     label="BUILD", env=build_env)
        if ret != 0:
            await self._log("warn", f"[BUILD] failed (exit {ret}) — check logs above")
        else:
            await self._log("info", "[BUILD] successful ✓")

    # ── step 3: start fuzzers ─────────────────────────────────────────────
    async def _step_start_fuzzers(self):
        job = self.job
        src       = Path(job.workdir) / "src"
        out_dir   = Path(job.workdir) / "output"
        corp_dir  = self._prepare_corpus()
        target    = self._resolve_target(src)

        if not target:
            # List candidate executables found in src to help the user
            candidates = [f for f in src.rglob("*")
                          if f.is_file() and os.access(f, os.X_OK)
                          and not f.suffix and f.stat().st_size > 0][:10]
            if candidates:
                await self._log("warn",
                    "target binary not found. Executable candidates in src/: "
                    + ", ".join(str(f.relative_to(src)) for f in candidates))
            else:
                await self._log("warn",
                    "target binary not found — build may have failed or "
                    "'Fuzz Target Binary' field is incorrect")
            job.status = "crashed"
            return

        await self._log("info", f"target: {target}")
        log_path  = Path(job.workdir) / "fuzz.log"

        n_slaves  = max(0, job.parallel_cores - 1)
        timeout_v = f"-V {job.duration}" if job.duration else ""
        dict_arg  = f"-x {shlex.quote(job.dict_file)}" if job.dict_file else ""

        def _afl_cmd(name: str, role_flag: str) -> str:
            # -m none: required for ASAN targets — ASAN uses ~20TB virtual address
            # space, AFL++'s default memory limit (50 MB) would kill every run.
            return (
                f"AFL_AUTORESUME=1 AFL_SKIP_CPUFREQ=1 AFL_NO_UI=1 "
                f"AFL_IMPORT_FIRST=1 "
                f"afl-fuzz {role_flag} -i {shlex.quote(str(corp_dir))} "
                f"-o {shlex.quote(str(out_dir))} "
                f"-m none "
                f"{dict_arg} {timeout_v} "
                f"-- {shlex.quote(str(target))} @@"
            )

        # master (or sole instance)
        master_name = "master" if n_slaves > 0 else "default"
        master_flag = f"-M {master_name}" if n_slaves > 0 else ""
        await self._log("info", f"starting AFL++ ({job.parallel_cores} core(s))")
        self._procs[master_name] = self._spawn(
            _afl_cmd(master_name, master_flag),
            str(src),
            log_path if n_slaves == 0 else Path(job.workdir) / f"{master_name}.log",
        )

        # slaves
        for i in range(n_slaves):
            name = f"slave{i+1}"
            await asyncio.sleep(1)  # stagger start
            self._procs[name] = self._spawn(
                _afl_cmd(name, f"-S {name}"),
                str(src),
                Path(job.workdir) / f"{name}.log",
            )

        job.status     = "running"
        job.started_at = time.time()
        job.save()
        await self.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})
        await self._log("info", "fuzzer started")

    # ── monitor: fuzzer_stats ─────────────────────────────────────────────
    async def _monitor_stats(self):
        job  = self.job
        # prefer master stats, fall back to default
        stats_candidates = [
            Path(job.workdir) / "output" / "master"  / "fuzzer_stats",
            Path(job.workdir) / "output" / "default" / "fuzzer_stats",
        ]

        while job.status == "running":
            await asyncio.sleep(2)
            try:
                stats_path = next((p for p in stats_candidates if p.exists()), None)
                if stats_path:
                    self._apply_fuzzer_stats(stats_path)

                job.runtime_sec = int(time.time() - job.started_at)
                job.save()

                stall = self._detect_stall()
                if stall != job.stall_reason:
                    job.stall_reason = stall
                    if stall:
                        await self._log("warn", f"stall detected: {stall}")
                    await self.broadcast({
                        "type": "stall_warning",
                        "job_id": job.id,
                        "reason": stall,
                    })

                await self.broadcast({
                    "type": "job_stats",
                    "job_id": job.id,
                    "data": self._stats_payload(),
                })
                await self.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})

            except Exception:
                pass

    def _apply_fuzzer_stats(self, path: Path):
        job = self.job
        raw: dict[str, str] = {}
        for line in path.read_text().splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                raw[k.strip()] = v.strip()

        def _int(k, default=0) -> int:
            try:
                return int(float(raw.get(k, default)))
            except (ValueError, TypeError):
                return default

        def _float(k, default=0.0) -> float:
            try:
                return float(raw.get(k, default))
            except (ValueError, TypeError):
                return default

        job.exec_per_sec    = _float("execs_per_sec")
        job.paths_found     = _int("paths_total")
        job.unique_crashes  = _int("unique_crashes")
        job.unique_hangs    = _int("unique_hangs")
        job.crashes         = job.unique_crashes
        job.corpus_count    = _int("corpus_count") or job.paths_found
        job.cycles_done     = _int("cycles_done")
        job.cycles_wo_finds = _int("cycles_wo_finds")
        job.time_wo_finds   = _int("time_wo_finds")
        job.pending_favs    = _int("pending_favs")
        job.pending_total   = _int("pending_total")
        job.edges_found     = _int("edges_found")
        job.total_edges     = _int("total_edges")

        stab = raw.get("stability", "100%").rstrip("%")
        try:
            job.stability = float(stab)
        except ValueError:
            pass

        cvg = raw.get("bitmap_cvg", "0%").rstrip("%")
        try:
            job.bitmap_cvg = float(cvg)
        except ValueError:
            pass

        self._exec_history.append(job.exec_per_sec)
        if len(self._exec_history) > 30:   # keep last 30 samples (60s)
            self._exec_history.pop(0)

    def _detect_stall(self) -> str:
        job = self.job
        if job.time_wo_finds >= STALL_TIME_WO_FINDS and job.runtime_sec > 300:
            return f"no new paths for {job.time_wo_finds}s"
        if job.cycles_wo_finds >= STALL_CYCLES_WO_FINDS:
            return f"no new paths for {job.cycles_wo_finds} cycles"
        if len(self._exec_history) >= 10:
            recent_avg = sum(self._exec_history[-5:]) / 5
            old_avg    = sum(self._exec_history[:5])  / 5
            if old_avg > 100 and recent_avg < old_avg * (1 - STALL_EXEC_DROP):
                drop = (1 - recent_avg / old_avg) * 100
                return f"exec/s dropped {drop:.0f}%"
        if job.stability < 75 and job.runtime_sec > 60:
            return f"low stability: {job.stability:.1f}%"
        return ""

    def _stats_payload(self) -> dict:
        j = self.job
        return {
            "exec_per_sec":    round(j.exec_per_sec),
            "paths_found":     j.paths_found,
            "unique_crashes":  j.unique_crashes,
            "unique_hangs":    j.unique_hangs,
            "corpus_count":    j.corpus_count,
            "stability":       f"{j.stability:.1f}",
            "bitmap_cvg":      f"{j.bitmap_cvg:.2f}",
            "edges_found":     j.edges_found,
            "total_edges":     j.total_edges,
            "cycles_done":     j.cycles_done,
            "cycles_wo_finds": j.cycles_wo_finds,
            "pending_favs":    j.pending_favs,
            "runtime_sec":     j.runtime_sec,
        }

    # ── monitor: crashes directory ─────────────────────────────────────────
    async def _watch_crashes(self):
        job      = self.job
        out_root = Path(job.workdir) / "output"
        target   = self._resolve_target(Path(job.workdir) / "src")
        if not target:
            return

        while job.status == "running":
            await asyncio.sleep(3)
            try:
                # collect from all instance crash dirs
                for crash_dir in out_root.glob("*/crashes"):
                    for crash_file in crash_dir.iterdir():
                        if crash_file.name.startswith("id:") and \
                                crash_file.name not in self._known_crash_files:
                            self._known_crash_files.add(crash_file.name)
                            asyncio.create_task(
                                self._triage_one(crash_file, str(target))
                            )
            except Exception:
                pass

    async def _triage_one(self, crash_file: Path, target: str):
        job = self.job
        await self._log("info", f"triaging crash: {crash_file.name[:60]}")
        try:
            report = await triage_crash(
                crash_file, target,
                job.id, job.workdir,
                self._known_crashes,
            )
        except Exception as e:
            await self._log("warn", f"triage failed: {e}")
            return

        if report is None:
            await self._log("info", "duplicate crash — skipped")
            return

        await self._log(
            "crash",
            f"CRASH [{report.severity}] {report.error_type}: {report.summary[:80]}",
        )
        await self.broadcast({
            "type": "crash_triaged",
            "job_id": job.id,
            "data": report.to_dict(),
        })

    # ── wait for all fuzzers to exit ───────────────────────────────────────
    async def _wait_for_exit(self):
        job = self.job
        while job.status == "running":
            await asyncio.sleep(2)
            if all(p.poll() is not None for p in self._procs.values()):
                break

    # ── stop everything ────────────────────────────────────────────────────
    async def _stop_all(self, final_status: str):
        job = self.job
        job.status     = final_status
        job.stopped_at = time.time()

        for name, proc in self._procs.items():
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:
                    proc.terminate()

        self._procs.clear()
        await self._log("info", f"fuzzer stopped (status: {final_status})")

        if final_status == "stopped":
            asyncio.create_task(self._minimize_corpus())

        job.save()
        await self.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})

    async def _minimize_corpus(self):
        """Run afl-cmin after session ends."""
        if not shutil.which("afl-cmin"):
            return
        job     = self.job
        out_dir = Path(job.workdir) / "output"
        queues  = list(out_dir.glob("*/queue"))
        if not queues:
            return
        target = self._resolve_target(Path(job.workdir) / "src")
        if not target:
            return

        await self._log("info", "minimizing corpus with afl-cmin …")
        src_queue = queues[0]
        min_dir   = Path(job.workdir) / "corpus_min"
        min_dir.mkdir(exist_ok=True)
        cmd = (
            f"afl-cmin -i {shlex.quote(str(src_queue))} "
            f"-o {shlex.quote(str(min_dir))} "
            f"-- {shlex.quote(str(target))} @@"
        )
        ret = await _shell(cmd, cwd=str(Path(job.workdir) / "src"))
        if ret == 0:
            n = len(list(min_dir.iterdir()))
            await self._log("info", f"corpus minimized → {n} files in corpus_min/")
        else:
            await self._log("warn", "afl-cmin failed")

    # ── helpers ────────────────────────────────────────────────────────────
    async def _log(self, level: str, msg: str):
        await self.broadcast({
            "type": "log",
            "job_id": self.job.id,
            "data": {"ts": time.strftime("%H:%M:%S"), "level": level, "msg": msg},
        })

    async def _stream_cmd(self, cmd: str, cwd: str, label: str,
                          env: dict | None = None) -> int:
        """Run shell command, stream each output line as a log WS message."""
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

    def _spawn(self, cmd: str, cwd: str, log_path: Path) -> subprocess.Popen:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        lf = open(log_path, "a")
        return subprocess.Popen(
            cmd, shell=True, cwd=cwd,
            stdout=lf, stderr=lf,
            start_new_session=True,
        )

    def _prepare_corpus(self) -> Path:
        job      = self.job
        corp_dir = Path(job.corpus_dir) if job.corpus_dir and Path(job.corpus_dir).is_dir() \
                   else Path(job.workdir) / "corpus"
        corp_dir.mkdir(exist_ok=True)
        # if corpus_min exists (from previous session), use it
        min_corpus = Path(job.workdir) / "corpus_min"
        if min_corpus.exists() and any(min_corpus.iterdir()):
            return min_corpus
        # seed with one empty file so AFL++ doesn't complain
        if not any(corp_dir.iterdir()):
            (corp_dir / "seed0").write_bytes(b"\x00")
        return corp_dir

    def _resolve_target(self, src: Path) -> Path | None:
        job = self.job

        # Priority 1: absolute path or src-relative explicit path
        explicit = [
            Path(job.target_binary) if job.target_binary else None,
            src / job.target_binary if job.target_binary else None,
        ]
        for p in explicit:
            if p and p.exists() and os.access(p, os.X_OK):
                return p

        # Priority 2: common default names
        for rel in ("fuzz_target", "build/fuzz_target", "fuzzer", "fuzz"):
            p = src / rel
            if p.exists() and os.access(p, os.X_OK):
                return p

        # Priority 3: basename search via rglob (user gave "fuzz/asn1" → find built binary)
        if job.target_binary:
            basename = Path(job.target_binary).name
            for f in sorted(src.rglob(basename)):
                if f.is_file() and os.access(f, os.X_OK):
                    return f

        # Priority 4: first executable in known fuzz dirs
        for dname in ("fuzz", "fuzzers", "fuzzing", "build/fuzz",
                       "tests/fuzz", "test/fuzz", "src/tools/fuzzing"):
            dpath = src / dname
            if dpath.is_dir():
                for f in sorted(dpath.iterdir()):
                    if f.is_file() and os.access(f, os.X_OK) and not f.suffix:
                        return f

        return None


# ── plot_data reader ───────────────────────────────────────────────────────
def read_plot_data(job: Job) -> list[dict]:
    """Parse AFL++ plot_data CSV, return list of dicts for chart seeding."""
    candidates = [
        Path(job.workdir) / "output" / "master"  / "plot_data",
        Path(job.workdir) / "output" / "default" / "plot_data",
    ]
    for path in candidates:
        if path.exists():
            return _parse_plot_data(path)
    return []


def _parse_plot_data(path: Path) -> list[dict]:
    lines = path.read_text().splitlines()
    # strip comment header
    data_lines = [l for l in lines if not l.startswith("#")]
    result = []
    for row in csv.reader(data_lines):
        if len(row) < 13:
            continue
        try:
            result.append({
                "timestamp":       int(row[0].strip()),
                "cycles_done":     int(row[1].strip()),
                "paths_total":     int(row[3].strip()),
                "unique_crashes":  int(row[7].strip()),
                "unique_hangs":    int(row[8].strip()),
                "execs_per_sec":   float(row[10].strip()),
                "edges_found":     int(row[12].strip()),
            })
        except (ValueError, IndexError):
            pass
    return result


# ── module-level helpers shared with main.py ───────────────────────────────
def _jobs_list_payload() -> list[dict]:
    from store import jobs
    return [
        {
            "id":      j.id,
            "name":    j.name,
            "engine":  j.engine,
            "status":  j.status,
            "crashes": j.crashes,
            "src":     j.source,
        }
        for j in jobs.values()
    ]


async def _shell(cmd: str, cwd: str = "/tmp") -> int:
    proc = await asyncio.create_subprocess_shell(
        cmd, cwd=cwd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    await proc.communicate()
    return proc.returncode or 0
