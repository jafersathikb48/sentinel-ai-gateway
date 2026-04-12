"""FastAPI application for the Sentinel AI Gateway."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException

from core.engine import SecurityViolationError, SentinelEngine
from core.schema import AgentAction

app = FastAPI(
    title="Sentinel AI Gateway",
    description="Enterprise security gateway for validating agent actions against MITRE ATLAS / NIST CSF 2.0",
    version="1.0.0",
)

engine = SentinelEngine()


@app.post("/api/v1/validate")
async def validate(action: AgentAction):
    """Validate an AgentAction. Returns 200 if safe, 403 with threat intel if blocked."""
    try:
        result = engine.validate_action(action)
        return result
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
async def metrics():
    """Return aggregate counters and recent audit log entries."""
    return engine.get_metrics(recent_limit=10)
