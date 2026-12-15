"""The DataTrail Audit web app: `datatrail audit-ui`, then open http://127.0.0.1:8400.

Runs on your own machine only. It can read any folder you name, so it refuses requests
that were not addressed to localhost (a web page elsewhere must not be able to use it).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from datatrail.audit import sandbox
from datatrail.audit.engine import Audit

STATIC = Path(__file__).parent / "static"
DEMOS = Path(__file__).resolve().parents[3] / "demo"
DEMO_APPS = [
    {"id": "paisapal", "name": "PaisaPal", "about": "Instant loans", "stack": "React + Supabase"},
    {"id": "tutornest", "name": "TutorNest", "about": "Tuition for school children",
     "stack": "React + Firebase"},
]  # fmt: skip
_GITHUB = re.compile(r"^(?:https://)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")


class Request(BaseModel):
    source: str


@dataclass
class Job:
    id: str
    source: str
    state: str = "running"  # running | done | failed
    events: list[dict] = field(default_factory=list)
    report: dict | None = None
    proof: dict | None = None
    error: str | None = None
    audit: Audit | None = None
    checkout: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def emit(self, stage: str, text: str) -> None:
        self.events.append({"stage": stage, "text": text})


def locate(job: Job) -> tuple[Path, str]:
    """The folder to audit and what to call it: a demo, a GitHub link or a local folder."""
    source = job.source.strip().strip('"')
    demo = next((d for d in DEMO_APPS if d["id"] == source), None)
    if demo:
        return DEMOS / demo["id"], demo["name"]
    link = _GITHUB.match(source)
    if link:
        owner, repo = link.groups()
        job.checkout = tempfile.mkdtemp(prefix="datatrail-")
        job.emit("read", f"Downloading {owner}/{repo} from GitHub")
        done = subprocess.run(
            ["git", "clone", "-q", "--depth", "1", "--", f"https://github.com/{owner}/{repo}.git",
             job.checkout],
            capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL,
        )  # fmt: skip
        if done.returncode:
            raise ValueError("Could not download that repository. Is it public?")
        return Path(job.checkout), repo
    folder = Path(source).expanduser()
    if not folder.is_absolute() or not folder.is_dir():
        raise ValueError("Enter a GitHub link or the full path of a folder on this computer.")
    return folder, folder.name


def work(job: Job) -> None:
    try:
        root, name = locate(job)
        job.audit = Audit(root, name, job.emit)
        job.report = job.audit.run()
        job.state = "done"
    except ValueError as exc:
        job.error, job.state = str(exc), "failed"
    except subprocess.TimeoutExpired:
        job.error, job.state = "The download took too long.", "failed"
    except Exception as exc:  # show the user something they can act on
        job.error, job.state = f"The audit stopped: {type(exc).__name__}: {exc}", "failed"
    finally:
        if job.checkout:
            shutil.rmtree(job.checkout, ignore_errors=True)


def create_app() -> FastAPI:
    app = FastAPI(title="DataTrail Audit", docs_url=None, redoc_url=None)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"]
    )
    jobs: dict[str, Job] = {}

    def get(job_id: str) -> Job:
        if job_id not in jobs:
            raise HTTPException(404, "no such audit")
        return jobs[job_id]

    @app.get("/api/setup")
    def setup() -> dict:
        return {"demos": DEMO_APPS if DEMOS.is_dir() else [], "missing": sandbox.available()}

    @app.post("/api/audits", status_code=202)
    def start(request: Request) -> dict:
        job = Job(uuid4().hex[:12], request.source)
        jobs[job.id] = job
        threading.Thread(target=work, args=(job,), daemon=True).start()
        return {"id": job.id}

    @app.get("/api/audits/{job_id}/events")
    def events(job_id: str, after: int = 0) -> StreamingResponse:
        job = get(job_id)

        def stream():
            sent = after
            while True:
                state = job.state
                while sent < len(job.events):
                    yield f"data: {json.dumps(job.events[sent])}\n\n"
                    sent += 1
                if state != "running":
                    end = json.dumps({"state": state, "error": job.error})
                    yield f"event: end\ndata: {end}\n\n"
                    return
                time.sleep(0.08)

        return StreamingResponse(stream(), media_type="text/event-stream")

    @app.get("/api/audits/{job_id}")
    def report(job_id: str) -> dict:
        job = get(job_id)
        if job.report is None:
            raise HTTPException(409, job.error or "still running")
        return job.report

    @app.post("/api/audits/{job_id}/fix")
    def fix(job_id: str) -> dict:
        """Apply the written fix to a fresh copy of the database and attack it again."""
        job = get(job_id)
        if job.audit is None or job.report is None:
            raise HTTPException(409, "run the audit first")
        with job.lock:
            if job.proof is None:
                try:
                    job.proof = job.audit.prove_fix()
                except sandbox.SandboxError as exc:
                    raise HTTPException(500, f"The sandbox stopped: {exc}") from exc
        return job.proof

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    app.mount("/", StaticFiles(directory=STATIC), name="static")
    return app


app = create_app()
