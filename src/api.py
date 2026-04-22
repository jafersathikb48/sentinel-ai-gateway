"""FastAPI application for the Sentinel AI Gateway."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from core.engine import SecurityViolationError, SentinelEngine
from core.schema import AgentAction


def resolve_static_dir() -> Path:
    """Locate the dashboard assets, including inside a PyInstaller bundle."""
    if getattr(sys, "frozen", False):
        bundle_root = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        return bundle_root / "static"
    return Path(__file__).resolve().parent.parent / "static"


STATIC_DIR = resolve_static_dir()

app = FastAPI(
    title="Sentinel AI Gateway",
    description="Defensive gateway that validates AI agent actions against MITRE ATLAS / NIST CSF 2.0 threat signatures",
    version="1.0.0",
)

engine = SentinelEngine()


@app.get("/")
def root():
    index = STATIC_DIR / "index.html"
    if not index.exists():
        raise HTTPException(status_code=404, detail="Dashboard not found")
    return FileResponse(index)


@app.post("/api/v1/validate")
def validate(action: AgentAction):
    """Validate an AgentAction. Returns 200 if safe, 403 with threat intel if blocked."""
    try:
        return engine.validate_action(action)
    except SecurityViolationError as exc:
        raise HTTPException(
            status_code=403,
            detail={
                "status": "BLOCKED",
                "message": exc.message,
                "threat_intel": exc.threat_intel,
            },
        ) from exc


@app.get("/api/v1/metrics")
def metrics(limit: int = Query(10, ge=1, le=100, description="Number of recent audit entries to return")):
    """Return aggregate counters and recent audit log entries."""
    return engine.get_metrics(recent_limit=limit)


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
