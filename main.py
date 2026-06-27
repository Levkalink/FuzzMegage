"""
FuzzPanel — FastAPI backend
Single entry point: serves frontend + REST API + WebSocket
"""

import asyncio
import json
import os
import shutil
import tarfile
import tempfile
import uuid
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, File, UploadFile, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from hub import hub, broadcast_server_stats
from store import (
    Job, jobs, load_all_jobs, load_crashes, crashes_to_list, JOBS_DIR
)
from engine.afl       import AFLRunner,       read_plot_data, _jobs_list_payload
from engine.libfuzzer import LibFuzzerRunner
from engine.honggfuzz import HonggfuzzRunner
from engine.ensemble  import EnsembleRunner
from engine.gofuzz    import GoFuzzRunner
from engine.atheris   import AtherisRunner
from engine.coverage  import full_coverage_report
from notifications    import (
    get_config, update_config, notify, test_notification,
    NotifConfig, EVENT_CRASH, EVENT_STALL, EVENT_COMPLETED, EVENT_FAILED,
)

FRONTEND = Path(__file__).parent / "frontend"
_runners: dict[str, AFLRunner | LibFuzzerRunner | HonggfuzzRunner | EnsembleRunner] = {}


# ── lifespan ───────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(_app: FastAPI):
    import psutil
    psutil.cpu_percent(interval=None)
    loaded = load_all_jobs()
    jobs.update(loaded)
    asyncio.create_task(broadcast_server_stats())
    yield


app = FastAPI(title="FuzzPanel", lifespan=lifespan)


# ── Job spec ───────────────────────────────────────────────────────────────
class JobSpec(BaseModel):
    name:           str
    source_type:    str       = "git"
    source:         str       = ""
    build_command:  str       = ""
    target_binary:  str       = ""
    engine:         str       = "afl++"
    duration:       int       = 0
    sanitizers:     list[str] = ["address", "undefined"]
    corpus_dir:     str       = ""
    dict_file:      str       = ""
    parallel_cores: int       = 1


# ── Jobs REST API ──────────────────────────────────────────────────────────
@app.get("/api/jobs")
def list_jobs():
    return _jobs_list_payload()


@app.post("/api/jobs")
async def create_job(spec: JobSpec):
    jid     = str(uuid.uuid4())[:8]
    workdir = str(JOBS_DIR / jid)
    Path(workdir).mkdir(parents=True, exist_ok=True)

    job = Job(
        id=jid, name=spec.name, engine=spec.engine,
        source_type=spec.source_type, source=spec.source,
        build_command=spec.build_command, target_binary=spec.target_binary,
        duration=spec.duration, sanitizers=spec.sanitizers,
        corpus_dir=spec.corpus_dir, dict_file=spec.dict_file,
        parallel_cores=max(1, spec.parallel_cores),
        workdir=workdir, status="building",
    )
    jobs[jid] = job
    job.save()

    await hub.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})
    asyncio.create_task(_run_job(jid))
    return {"id": jid, "status": "building"}


@app.post("/api/jobs/{jid}/stop")
async def stop_job(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    runner = _runners.get(jid)
    if runner:
        await runner.stop()
    elif job.status == "running":
        job.status = "stopped"
        job.save()
    await hub.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})
    return {"status": "stopped"}


@app.delete("/api/jobs/{jid}")
async def delete_job(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    runner = _runners.pop(jid, None)
    if runner:
        await runner.stop()
    del jobs[jid]
    await hub.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})
    return {"deleted": jid}


@app.get("/api/jobs/{jid}")
def get_job(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    return job.to_dict()


@app.get("/api/jobs/{jid}/crashes")
def get_crashes(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    return crashes_to_list(load_crashes(job))


@app.get("/api/jobs/{jid}/plot_data")
def get_plot_data(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    return read_plot_data(job)


# ── Dashboard ──────────────────────────────────────────────────────────────
@app.get("/api/dashboard")
def get_dashboard():
    all_jobs = list(jobs.values())
    running  = [j for j in all_jobs if j.status == "running"]
    return {
        "total_jobs":       len(all_jobs),
        "running":          len(running),
        "stopped":          sum(1 for j in all_jobs if j.status == "stopped"),
        "crashed":          sum(1 for j in all_jobs if j.status == "crashed"),
        "building":         sum(1 for j in all_jobs if j.status == "building"),
        "total_crashes":    sum(j.crashes      for j in all_jobs),
        "total_paths":      sum(j.paths_found  for j in all_jobs),
        "total_exec_per_sec": sum(j.exec_per_sec for j in running),
        "jobs": sorted(
            [j.to_dict() for j in all_jobs],
            key=lambda d: d["created_at"], reverse=True,
        ),
    }


# ── Crash download ─────────────────────────────────────────────────────────
@app.get("/api/jobs/{jid}/crashes/{crash_id}/download")
def download_crash_file(jid: str, crash_id: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    crashes = load_crashes(job)
    crash = next((c for c in crashes if c.id == crash_id), None)
    if not crash:
        raise HTTPException(404, "crash not found")
    workdir = Path(job.workdir)
    for f in (workdir / "output").glob(f"*/crashes/{crash.filename}"):
        return FileResponse(str(f), filename=f.name, media_type="application/octet-stream")
    for f in (workdir / "artifacts").glob(crash.filename):
        return FileResponse(str(f), filename=f.name, media_type="application/octet-stream")
    raise HTTPException(404, "crash file not found on disk")


# ── Log download ────────────────────────────────────────────────────────────
@app.get("/api/jobs/{jid}/log")
def download_log(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    log_file = Path(job.workdir) / "fuzz.log"
    if not log_file.exists():
        raise HTTPException(404, "log file not found")
    return FileResponse(str(log_file), filename=f"{job.name}-fuzz.log", media_type="text/plain")


# ── SARIF export ────────────────────────────────────────────────────────────
@app.get("/api/jobs/{jid}/crashes/sarif")
def export_sarif(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    crashes = load_crashes(job)
    sev_level = {
        "EXPLOITABLE": "error",
        "PROBABLY_EXPLOITABLE": "error",
        "PROBABLY_NOT_EXPLOITABLE": "warning",
        "UNKNOWN": "note",
    }
    rules_seen: dict[str, dict] = {}
    results = []
    for c in crashes:
        rule_id = c.error_type.upper().replace("-", "_").replace(" ", "_")
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "name": c.error_type.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": c.error_type},
            }
        results.append({
            "ruleId": rule_id,
            "level": sev_level.get(c.severity, "note"),
            "message": {"text": c.summary or c.error_type},
            "fingerprints": {"stackHash/v1": c.stack_hash},
            "properties": {
                "severity": c.severity,
                "signal": c.signal,
                "original_size": c.original_size,
                "minimized_size": c.minimized_size,
                "stack_frames": c.stack_frames[:5],
            },
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "FuzzPanel", "semanticVersion": "1.0.0",
                "rules": list(rules_seen.values()),
            }},
            "results": results,
        }],
    }
    return JSONResponse(
        content=sarif,
        headers={"Content-Disposition": f'attachment; filename="{job.name}-crashes.sarif"'},
    )


# ── Corpus browser ──────────────────────────────────────────────────────────
def _corpus_dirs(job: Job) -> list[dict]:
    workdir = Path(job.workdir)
    candidates = [
        ("queue",     workdir / "output" / "master" / "queue"),
        ("minimized", workdir / "corpus_min"),
        ("seeds",     workdir / "corpus"),
    ]
    dirs = []
    for label, path in candidates:
        if not path.is_dir():
            continue
        files = []
        for f in sorted(path.iterdir()):
            if f.is_file():
                st = f.stat()
                files.append({"name": f.name, "size": st.st_size, "mtime": int(st.st_mtime)})
        dirs.append({"label": label, "count": len(files), "files": files})
    return dirs


def _safe_corpus_file(job: Job, dir_label: str, filename: str) -> Path:
    workdir = Path(job.workdir)
    dir_map = {
        "queue":     workdir / "output" / "master" / "queue",
        "minimized": workdir / "corpus_min",
        "seeds":     workdir / "corpus",
    }
    base = dir_map.get(dir_label)
    if not base:
        raise HTTPException(400, "unknown directory")
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(400, "invalid filename")
    filepath = base / filename
    try:
        filepath.resolve().relative_to(base.resolve())
    except ValueError:
        raise HTTPException(400, "path traversal detected")
    return filepath


@app.get("/api/jobs/{jid}/corpus")
def list_corpus(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    return {"dirs": _corpus_dirs(job)}


@app.get("/api/jobs/{jid}/corpus/{dir_label}/{filename}/download")
def download_corpus_file(jid: str, dir_label: str, filename: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    f = _safe_corpus_file(job, dir_label, filename)
    if not f.exists():
        raise HTTPException(404, "file not found")
    return FileResponse(str(f), filename=filename, media_type="application/octet-stream")


@app.delete("/api/jobs/{jid}/corpus/{dir_label}/{filename}")
def delete_corpus_file(jid: str, dir_label: str, filename: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    f = _safe_corpus_file(job, dir_label, filename)
    if not f.exists():
        raise HTTPException(404, "file not found")
    f.unlink()
    return {"deleted": filename}


# ── Archive upload ──────────────────────────────────────────────────────────
@app.post("/api/upload")
async def upload_archive(file: UploadFile = File(...)):
    fname  = Path(file.filename or "upload").name
    suffix = fname.lower()
    tmp    = Path(tempfile.mkdtemp(prefix="fuzzpanel-upload-"))
    arc    = tmp / fname
    arc.write_bytes(await file.read())
    extract = tmp / "extracted"
    extract.mkdir()
    try:
        if any(suffix.endswith(x) for x in (".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            with tarfile.open(arc) as t:
                t.extractall(extract)
        elif suffix.endswith(".zip"):
            with zipfile.ZipFile(arc) as z:
                z.extractall(extract)
        else:
            shutil.rmtree(tmp, ignore_errors=True)
            raise HTTPException(400, "unsupported archive (.tar.gz, .tgz, .zip only)")
    except HTTPException:
        raise
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        raise HTTPException(400, f"extraction failed: {e}")
    arc.unlink()
    return {"path": str(extract), "name": fname}


# ── Job cleanup ─────────────────────────────────────────────────────────────
@app.post("/api/jobs/{jid}/cleanup")
async def cleanup_job(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    if job.status == "running":
        raise HTTPException(400, "stop the job before cleanup")
    workdir = Path(job.workdir)
    freed   = 0
    # Truncate log files > 5000 lines
    for log_file in workdir.glob("*.log"):
        try:
            size_before = log_file.stat().st_size
            lines = log_file.read_text(errors="replace").splitlines()
            if len(lines) > 5000:
                log_file.write_text("\n".join(lines[-5000:]) + "\n")
                freed += size_before - log_file.stat().st_size
        except Exception:
            pass
    # Remove build source tree (re-cloneable)
    src = workdir / "src"
    if src.exists():
        freed += sum(f.stat().st_size for f in src.rglob("*") if f.is_file())
        shutil.rmtree(src, ignore_errors=True)
    return {"freed_bytes": freed, "freed_mb": round(freed / 1_048_576, 1)}


# ── Crash verify (regression check) ────────────────────────────────────────
class VerifySpec(BaseModel):
    build_cmd:   str = ""   # defaults to job's build_command if empty
    binary_path: str = ""   # defaults to job's target_binary if empty


@app.post("/api/jobs/{jid}/crashes/{crash_id}/verify")
async def verify_crash(jid: str, crash_id: str, spec: VerifySpec):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")

    crashes = load_crashes(job)
    crash = next((c for c in crashes if c.id == crash_id), None)
    if not crash:
        raise HTTPException(404, "crash not found")

    # Locate crash input file on disk
    workdir = Path(job.workdir)
    crash_file: Path | None = None
    for f in (workdir / "output").glob(f"*/crashes/{crash.filename}"):
        crash_file = f
        break
    if crash_file is None:
        for f in (workdir / "artifacts").glob(crash.filename):
            crash_file = f
            break
    if crash_file is None:
        raise HTTPException(404, "crash input file not found on disk")

    src_dir = workdir / "src"
    if not src_dir.is_dir():
        raise HTTPException(400, "source directory missing — cleanup may have deleted it")

    build_cmd = spec.build_cmd.strip() or job.build_command
    if not build_cmd:
        raise HTTPException(400, "no build command specified")

    # ── Build step ──────────────────────────────────────────────────────────
    build_env = {
        **os.environ,
        "CC": "clang", "CXX": "clang++",
        "CFLAGS":   "-fsanitize=address -g -O1",
        "CXXFLAGS": "-fsanitize=address -g -O1",
    }
    try:
        proc = await asyncio.create_subprocess_shell(
            build_cmd, cwd=str(src_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=build_env,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
        except asyncio.TimeoutError:
            proc.kill()
            return JSONResponse({"status": "error", "message": "build timed out (120 s)"})
        build_out = stdout.decode(errors="replace")[-4096:]
    except Exception as e:
        return JSONResponse({"status": "error", "message": f"build error: {e}"})

    if proc.returncode != 0:
        _update_crash_verify(crash, job, "error", build_out)
        return JSONResponse({"status": "error", "message": "build failed", "build_output": build_out})

    # ── Locate binary ───────────────────────────────────────────────────────
    rel = (spec.binary_path.strip() or job.target_binary).lstrip("./")
    binary = src_dir / rel
    if not binary.exists():
        # last-resort: find by basename inside src_dir
        candidates = list(src_dir.rglob(Path(rel).name))
        if candidates:
            binary = candidates[0]
        else:
            _update_crash_verify(crash, job, "error", build_out)
            return JSONResponse({"status": "error",
                                 "message": f"binary not found: {rel}",
                                 "build_output": build_out})

    # ── Run crash input ─────────────────────────────────────────────────────
    # AFL++ targets use @@ (file argument), NOT stdin. Pass crash file as arg.
    run_env = {
        **os.environ,
        "ASAN_OPTIONS": "detect_leaks=0:timeout_mb=100:halt_on_error=1",
    }
    try:
        rproc = await asyncio.create_subprocess_exec(
            str(binary), str(crash_file),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=run_env,
        )
        try:
            rout, _ = await asyncio.wait_for(rproc.communicate(), timeout=30)
        except asyncio.TimeoutError:
            rproc.kill()
            rout = b"(timed out - no crash)"
            rproc.returncode = 0
        run_out = rout.decode(errors="replace")[-3072:]
    except Exception as e:
        _update_crash_verify(crash, job, "error", str(e))
        return JSONResponse({"status": "error", "message": f"run error: {e}"})

    still_crashes = rproc.returncode not in (0,)
    result = "still_crashes" if still_crashes else "fixed"
    _update_crash_verify(crash, job, result, run_out)

    return {"status": result, "build_output": build_out, "run_output": run_out}


def _update_crash_verify(crash, job: Job, status: str, output: str):
    crash.verify_status = status
    crash.verify_output = output[-2048:]
    crash.save(job.workdir)


# ── Coverage API ───────────────────────────────────────────────────────────
@app.get("/api/jobs/{jid}/coverage")
async def get_coverage(jid: str):
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    return await full_coverage_report(job)


@app.get("/api/jobs/{jid}/coverage/html")
def get_coverage_html(jid: str):
    """Serve generated HTML coverage report if available."""
    job = jobs.get(jid)
    if not job:
        raise HTTPException(404, "job not found")
    html_candidates = [
        Path(job.workdir) / "cov_report" / "web"  / "index.html",
        Path(job.workdir) / "html_report" / "index.html",
    ]
    for f in html_candidates:
        if f.exists():
            return FileResponse(str(f))
    raise HTTPException(404, "coverage HTML not available — run with gcov/llvm-cov instrumentation")


# ── Notification config API ────────────────────────────────────────────────
_HARNESSES_DIR = Path(__file__).parent / "harnesses"


@app.get("/api/harnesses")
def list_harnesses():
    """List all bundled harness packages with metadata."""
    if not _HARNESSES_DIR.exists():
        return []
    result = []
    for d in sorted(_HARNESSES_DIR.iterdir()):
        if not d.is_dir():
            continue
        files = [f.name for f in sorted(d.iterdir()) if f.is_file()]
        langs = set()
        for f in files:
            if f.endswith(".c") or f.endswith(".cc") or f.endswith(".cpp"):
                langs.add("C/C++")
            elif f.endswith(".py"):
                langs.add("Python")
        result.append({
            "name":  d.name,
            "files": files,
            "langs": sorted(langs),
        })
    return result


@app.get("/api/harnesses/{target}/{filename}")
def download_harness(target: str, filename: str):
    """Download a specific harness file."""
    # Sanitize — no path traversal
    if ".." in target or "/" in target or ".." in filename or "/" in filename:
        raise HTTPException(status_code=400, detail="invalid path")
    path = _HARNESSES_DIR / target / filename
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=404, detail="harness not found")
    media = "text/x-csrc" if filename.endswith(".c") else "text/plain"
    return FileResponse(path, media_type=media, filename=filename)


@app.get("/api/notifications/config")
def get_notif_config():
    cfg = get_config()
    d   = cfg.__dict__.copy()
    d.pop("smtp_pass", None)   # never return password
    return d


@app.post("/api/notifications/config")
async def set_notif_config(data: dict):
    update_config(data)
    return {"status": "saved"}


@app.post("/api/notifications/test/{channel}")
async def test_notif(channel: str):
    if channel not in ("webhook", "email"):
        raise HTTPException(400, "channel must be 'webhook' or 'email'")
    ok = await test_notification(channel)
    return {"sent": ok}


# ── Job runner dispatcher ──────────────────────────────────────────────────
async def _run_job(jid: str):
    job = jobs.get(jid)
    if not job:
        return

    runners = {
        "afl++":      AFLRunner,
        "libfuzzer":  LibFuzzerRunner,
        "honggfuzz":  HonggfuzzRunner,
        "ensemble":   EnsembleRunner,
        "go":         GoFuzzRunner,
        "atheris":    AtherisRunner,
    }
    RunnerClass = runners.get(job.engine, AFLRunner)
    runner = RunnerClass(job, _notifying_broadcast(job))
    _runners[jid] = runner

    try:
        await runner.run()
        if job.status == "stopped":
            await notify(EVENT_COMPLETED, job.name, job.id,
                         f"paths: {job.paths_found}, crashes: {job.crashes}")
        else:
            await notify(EVENT_FAILED, job.name, job.id, f"status: {job.status}")
    finally:
        _runners.pop(jid, None)


def _notifying_broadcast(job: Job):
    """Wrap hub.broadcast to fire notifications on crash/stall events."""
    async def _wrap(msg: dict):
        await hub.broadcast(msg)
        if msg.get("type") == "crash_triaged" and msg.get("job_id") == job.id:
            d = msg.get("data", {})
            await notify(
                EVENT_CRASH, job.name, job.id,
                f"{d.get('error_type','unknown')} [{d.get('severity','?')}]: {d.get('summary','')}",
            )
        elif msg.get("type") == "stall_warning" and msg.get("job_id") == job.id:
            reason = msg.get("reason", "")
            if reason:
                await notify(EVENT_STALL, job.name, job.id, reason)
    return _wrap


# ── WebSocket endpoint ─────────────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await hub.connect(ws)
    try:
        await hub.send(ws, {"type": "jobs_list", "data": _jobs_list_payload()})

        async for raw in ws.iter_text():
            try:
                msg = json.loads(raw)
            except Exception:
                continue

            t   = msg.get("type")
            jid = msg.get("job_id")

            if t == "stop_job" and jid:
                job = jobs.get(jid)
                if job:
                    runner = _runners.get(jid)
                    if runner:
                        await runner.stop()
                    else:
                        job.status = "stopped"; job.save()
                    await hub.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})

            elif t == "delete_job" and jid:
                if jid in jobs:
                    runner = _runners.pop(jid, None)
                    if runner:
                        await runner.stop()
                    del jobs[jid]
                    await hub.broadcast({"type": "jobs_list", "data": _jobs_list_payload()})

            elif t == "get_crashes" and jid:
                job = jobs.get(jid)
                if job:
                    await hub.send(ws, {
                        "type": "crashes_list", "job_id": jid,
                        "data": crashes_to_list(load_crashes(job)),
                    })

            elif t == "get_plot_data" and jid:
                job = jobs.get(jid)
                if job:
                    await hub.send(ws, {
                        "type": "plot_data", "job_id": jid,
                        "data": read_plot_data(job),
                    })

            elif t == "get_coverage" and jid:
                job = jobs.get(jid)
                if job:
                    cov = await full_coverage_report(job)
                    await hub.send(ws, {"type": "coverage", "job_id": jid, "data": cov})

    except WebSocketDisconnect:
        pass
    finally:
        hub.disconnect(ws)


# ── Static files ───────────────────────────────────────────────────────────
@app.get("/")
def index():
    return FileResponse(FRONTEND / "index.html")

app.mount("/", StaticFiles(directory=str(FRONTEND)), name="static")


# ── Entry point ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()
    print(f"\n  FuzzPanel  →  http://{a.host}:{a.port}/\n")
    uvicorn.run("main:app", host=a.host, port=a.port, reload=False)
