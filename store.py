"""
Job persistence — each job is stored as jobs/<id>/job.json
Crashes are stored as jobs/<id>/crash_reports/<crash_id>.json
"""

import json
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Optional

JOBS_DIR = Path(__file__).parent / "jobs"
JOBS_DIR.mkdir(exist_ok=True)


# ── Job model ──────────────────────────────────────────────────────────────
@dataclass
class Job:
    id: str
    name: str
    engine: str
    source_type: str
    source: str
    build_command: str
    target_binary: str
    duration: int
    sanitizers: list
    corpus_dir: str
    dict_file: str
    parallel_cores: int = 1

    status: str = "pending"     # pending|building|running|stopped|crashed
    crashes: int = 0
    created_at: float = field(default_factory=time.time)
    started_at: float = 0.0
    stopped_at: float = 0.0
    workdir: str = ""

    # live AFL++ stats (full fuzzer_stats)
    exec_per_sec:    float = 0.0
    paths_found:     int   = 0
    unique_crashes:  int   = 0
    unique_hangs:    int   = 0
    corpus_count:    int   = 0
    stability:       float = 100.0
    bitmap_cvg:      float = 0.0
    edges_found:     int   = 0
    total_edges:     int   = 0
    cycles_done:     int   = 0
    cycles_wo_finds: int   = 0
    time_wo_finds:   int   = 0
    pending_favs:    int   = 0
    pending_total:   int   = 0
    runtime_sec:     int   = 0

    # stall state
    stall_reason: str = ""      # "" = no stall

    def to_dict(self) -> dict:
        return asdict(self)

    def save(self):
        path = Path(self.workdir) / "job.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2))


# ── Crash model ────────────────────────────────────────────────────────────
@dataclass
class CrashReport:
    id: str
    job_id: str
    filename: str           # original crash filename from AFL++
    signal: int
    error_type: str         # heap-buffer-overflow / use-after-free / ...
    summary: str            # one-line ASAN SUMMARY
    stack_hash: str         # SHA256 of first 4 function names
    stack_frames: list      # [str, ...]  symbolized frames
    original_size: int
    minimized_size: int = 0
    severity: str = "UNKNOWN"   # EXPLOITABLE / PROBABLY_EXPLOITABLE / ...
    duplicate_of: Optional[str] = None
    found_at: float = field(default_factory=time.time)
    triaged: bool = False
    verify_status: Optional[str] = None   # None | "fixed" | "still_crashes" | "error"
    verify_output: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    def save(self, workdir: str):
        reports_dir = Path(workdir) / "crash_reports"
        reports_dir.mkdir(exist_ok=True)
        (reports_dir / f"{self.id}.json").write_text(
            json.dumps(self.to_dict(), indent=2)
        )


# ── Registry ───────────────────────────────────────────────────────────────
jobs: dict[str, Job] = {}


def load_all_jobs() -> dict[str, Job]:
    """Called at startup — restore jobs from disk."""
    loaded = {}
    for job_json in JOBS_DIR.glob("*/job.json"):
        try:
            data = json.loads(job_json.read_text())
            job = Job(**data)
            # jobs that were running when server died → mark stopped
            if job.status in ("running", "building"):
                job.status = "stopped"
                job.save()
            loaded[job.id] = job
        except Exception as e:
            print(f"[store] failed to load {job_json}: {e}")
    return loaded


def load_crashes(job: Job) -> list[CrashReport]:
    reports_dir = Path(job.workdir) / "crash_reports"
    if not reports_dir.exists():
        return []
    out = []
    for f in sorted(reports_dir.glob("*.json")):
        try:
            data = json.loads(f.read_text())
            out.append(CrashReport(**data))
        except Exception:
            pass
    return out


def crashes_to_list(crashes: list[CrashReport]) -> list[dict]:
    return [c.to_dict() for c in crashes]
