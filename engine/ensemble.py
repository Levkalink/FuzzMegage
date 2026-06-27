"""
Ensemble runner — AFL++ + libFuzzer (+ optionally Honggfuzz) simultaneously.
Corpus sync task runs every SYNC_INTERVAL seconds:
  AFL++ queue  →  afl-cmin  →  shared_corpus/
  libFuzzer    →  merge -merge=1  →  shared_corpus/
Both engines start from the same shared corpus.
Aggregated stats are broadcast as a single job_stats message.
"""

import asyncio
import shlex
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Awaitable

from store import Job
from engine.afl import AFLRunner, _shell as afl_shell
from engine.libfuzzer import LibFuzzerRunner

SYNC_INTERVAL = 300   # 5 minutes


class EnsembleRunner:
    def __init__(self, job: Job, broadcast: Callable[[dict], Awaitable]):
        self.job       = job
        self.broadcast = broadcast

        # Shared corpus lives at jobs/<id>/ensemble_corpus/
        self._corpus   = Path(job.workdir) / "ensemble_corpus"
        self._corpus.mkdir(exist_ok=True)
        if not any(self._corpus.iterdir()):
            (self._corpus / "seed0").write_bytes(b"\x00")

        # Patch job to point both engines at the shared corpus
        self._afl_job = _clone_job(job, engine="afl++",     corpus_dir=str(self._corpus))
        self._lf_job  = _clone_job(job, engine="libfuzzer", corpus_dir=str(self._corpus))

        self._afl = AFLRunner(self._afl_job, self._tagged_broadcast("afl++"))
        self._lf  = LibFuzzerRunner(self._lf_job, self._tagged_broadcast("libfuzzer"))

        self._stats = _AggStats()

    # ── public ─────────────────────────────────────────────────────────────
    async def run(self):
        job = self.job
        await self._log("info", "engine: Ensemble (AFL++ + libFuzzer)")
        await self._log("info", f"shared corpus: {self._corpus}")

        job.status     = "building"
        job.started_at = time.time()
        job.save()

        try:
            await asyncio.gather(
                self._afl.run(),
                self._lf.run(),
                self._sync_loop(),
                self._aggregate_stats_loop(),
            )
        except asyncio.CancelledError:
            pass
        finally:
            job.status     = "stopped"
            job.stopped_at = time.time()
            job.save()
            from engine.afl import _jobs_list_payload
            await self.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})

    async def stop(self):
        await self._afl.stop()
        await self._lf.stop()

    # ── corpus sync ─────────────────────────────────────────────────────────
    async def _sync_loop(self):
        await asyncio.sleep(60)   # first sync after 1 minute
        while self.job.status in ("building", "running"):
            await self._sync_corpus()
            await asyncio.sleep(SYNC_INTERVAL)

    async def _sync_corpus(self):
        await self._log("info", "syncing corpus between engines …")
        synced = 0

        # 1. AFL++ queue → shared corpus (via afl-cmin if available)
        afl_queue = Path(self._afl_job.workdir) / "output" / "master" / "queue"
        if not afl_queue.exists():
            afl_queue = Path(self._afl_job.workdir) / "output" / "default" / "queue"

        if afl_queue.exists() and shutil.which("afl-cmin"):
            min_tmp = Path(self.job.workdir) / "_afl_min_tmp"
            min_tmp.mkdir(exist_ok=True)
            target = _find_target(Path(self._afl_job.workdir) / "src")
            if target:
                ret = await afl_shell(
                    f"afl-cmin -i {shlex.quote(str(afl_queue))} "
                    f"-o {shlex.quote(str(min_tmp))} "
                    f"-- {shlex.quote(str(target))} @@",
                    cwd=str(Path(self._afl_job.workdir) / "src"),
                )
                if ret == 0:
                    for f in min_tmp.iterdir():
                        dest = self._corpus / f.name
                        if not dest.exists():
                            shutil.copy2(f, dest)
                            synced += 1
                shutil.rmtree(min_tmp, ignore_errors=True)
        elif afl_queue.exists():
            # simple copy without minimization
            for f in afl_queue.iterdir():
                if f.name.startswith("id:"):
                    dest = self._corpus / f.name
                    if not dest.exists():
                        shutil.copy2(f, dest)
                        synced += 1

        # 2. libFuzzer artifacts (new corpus elements) → shared corpus
        lf_corpus = Path(self._lf_job.workdir) / "corpus"
        if lf_corpus.exists():
            for f in lf_corpus.iterdir():
                dest = self._corpus / f"lf_{f.name}"
                if not dest.exists():
                    shutil.copy2(f, dest)
                    synced += 1

        # 3. libFuzzer merge to deduplicate the shared corpus
        lf_target = _find_target(Path(self._lf_job.workdir) / "src")
        if lf_target and shutil.which(str(lf_target)):
            merge_tmp = Path(self.job.workdir) / "_lf_merge_tmp"
            merge_tmp.mkdir(exist_ok=True)
            await afl_shell(
                f"{shlex.quote(str(lf_target))} -merge=1 "
                f"{shlex.quote(str(merge_tmp))} {shlex.quote(str(self._corpus))}",
                cwd=str(Path(self._lf_job.workdir) / "src"),
            )
            # replace shared corpus with merged result if non-empty
            merged = list(merge_tmp.iterdir())
            if merged:
                for f in list(self._corpus.iterdir()):
                    f.unlink(missing_ok=True)
                for f in merged:
                    shutil.copy2(f, self._corpus / f.name)
            shutil.rmtree(merge_tmp, ignore_errors=True)

        await self._log("info", f"corpus sync done — {synced} new inputs added")

    # ── aggregate stats ──────────────────────────────────────────────────────
    async def _aggregate_stats_loop(self):
        while self.job.status in ("building", "running"):
            await asyncio.sleep(5)
            self._aggregate()

    def _aggregate(self):
        job = self.job
        a   = self._afl_job
        lf  = self._lf_job

        job.exec_per_sec   = a.exec_per_sec + lf.exec_per_sec
        job.paths_found    = max(a.paths_found, lf.paths_found)
        job.unique_crashes = a.unique_crashes + lf.unique_crashes
        job.crashes        = job.unique_crashes
        job.corpus_count   = max(a.corpus_count, lf.corpus_count)
        job.runtime_sec    = int(time.time() - job.started_at)
        # AFL++ provides more detailed coverage data
        job.edges_found    = a.edges_found
        job.total_edges    = a.total_edges
        job.bitmap_cvg     = a.bitmap_cvg
        job.stability      = a.stability
        job.cycles_done    = a.cycles_done
        job.status         = "running" if (
            self._afl_job.status == "running" or self._lf_job.status == "running"
        ) else "stopped"
        job.save()

        asyncio.create_task(self.broadcast({
            "type":   "job_stats",
            "job_id": job.id,
            "data": {
                "exec_per_sec":   round(job.exec_per_sec),
                "paths_found":    job.paths_found,
                "unique_crashes": job.unique_crashes,
                "unique_hangs":   job.unique_hangs,
                "corpus_count":   job.corpus_count,
                "stability":      f"{job.stability:.1f}",
                "bitmap_cvg":     f"{job.bitmap_cvg:.2f}",
                "edges_found":    job.edges_found,
                "total_edges":    job.total_edges,
                "cycles_done":    job.cycles_done,
                "cycles_wo_finds":a.cycles_wo_finds,
                "pending_favs":   a.pending_favs,
                "runtime_sec":    job.runtime_sec,
            },
        }))

    # ── helpers ──────────────────────────────────────────────────────────────
    def _tagged_broadcast(self, tag: str):
        """Wrap broadcast to prefix log messages with engine tag."""
        outer = self.broadcast
        job   = self.job

        async def _wrap(msg: dict):
            if msg.get("type") == "log" and msg.get("job_id") == self._afl_job.id:
                msg = dict(msg)
                msg["job_id"] = job.id
                d = dict(msg["data"])
                d["msg"] = f"[{tag}] {d['msg']}"
                msg["data"] = d
            elif msg.get("type") == "log" and msg.get("job_id") == self._lf_job.id:
                msg = dict(msg)
                msg["job_id"] = job.id
                d = dict(msg["data"])
                d["msg"] = f"[{tag}] {d['msg']}"
                msg["data"] = d
            elif msg.get("type") == "crash_triaged":
                msg = dict(msg)
                msg["job_id"] = job.id
            elif msg.get("type") in ("jobs_list",):
                return   # suppress sub-job list updates
            await outer(msg)

        return _wrap

    async def _log(self, level: str, msg: str):
        await self.broadcast({
            "type":   "log",
            "job_id": self.job.id,
            "data":   {"ts": time.strftime("%H:%M:%S"), "level": level, "msg": msg},
        })


# ── helpers ─────────────────────────────────────────────────────────────────
@dataclass
class _AggStats:
    exec_per_sec:   float = 0.0
    paths_found:    int   = 0
    unique_crashes: int   = 0


def _clone_job(job: Job, engine: str, corpus_dir: str) -> Job:
    """Shallow copy of Job with engine and corpus_dir overridden."""
    import copy, uuid
    j = copy.copy(job)
    j.id          = f"{job.id}-{engine[:3]}"
    j.engine      = engine
    j.corpus_dir  = corpus_dir
    j.workdir     = str(Path(job.workdir) / f"sub_{engine.replace('+','p')}")
    Path(j.workdir).mkdir(parents=True, exist_ok=True)
    # point source dir to parent's src (already cloned)
    parent_src = Path(job.workdir) / "src"
    j.source      = str(parent_src) if parent_src.exists() else job.source
    j.source_type = "path" if parent_src.exists() else job.source_type
    return j


def _find_target(src: Path) -> Path | None:
    for name in ("fuzz_target", "build/fuzz_target"):
        p = src / name
        if p.exists() and p.stat().st_size > 0:
            return p
    return None
