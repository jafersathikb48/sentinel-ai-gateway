"""FastAPI application for the Sentinel AI Gateway."""

import os
import sys
import threading
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from core.engine import SecurityViolationError, SentinelEngine
from core.schema import AgentAction

ALLOWED_HOSTS_ENV_VAR = "SENTINEL_ALLOWED_HOSTS"
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

# Applied to the dashboard page only: FastAPI's /docs page loads its own CDN assets.
DASHBOARD_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def resolve_static_dir() -> Path:
    """Locate the dashboard assets, including inside a PyInstaller bundle."""
    if getattr(sys, "frozen", False):
        bundle_root = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        return bundle_root / "static"
    return Path(__file__).resolve().parent.parent / "static"


def allowed_hosts_from_env() -> list[str]:
    """Host header values the API accepts, from SENTINEL_ALLOWED_HOSTS (comma-separated)."""
    raw = os.environ.get(ALLOWED_HOSTS_ENV_VAR, "")
    hosts = [host.strip() for host in raw.split(",") if host.strip()]
    return hosts or list(DEFAULT_ALLOWED_HOSTS)


STATIC_DIR = resolve_static_dir()


def create_app(
    engine: SentinelEngine | None = None,
    allowed_hosts: Sequence[str] | None = None,
) -> FastAPI:
    """Build the gateway application.

    ``engine`` defaults to a SentinelEngine on the configured audit database, created on
    first use. ``allowed_hosts`` defaults to SENTINEL_ALLOWED_HOSTS or 127.0.0.1/localhost;
    requests with any other Host header are rejected, which blocks DNS-rebinding access
    from web pages to a gateway running on the local machine.
    """
    app = FastAPI(
        title="Sentinel AI Gateway",
        description=(
            "Defensive gateway that validates AI agent actions against threat signatures "
            "with MITRE ATLAS and NIST CSF 2.0 references"
        ),
        version="1.0.0",
    )

    hosts = list(allowed_hosts) if allowed_hosts is not None else allowed_hosts_from_env()
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts)

    @app.middleware("http")
    async def add_security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    engine_lock = threading.Lock()
    state: dict[str, SentinelEngine] = {}
    if engine is not None:
        state["engine"] = engine

    def get_engine() -> SentinelEngine:
        if "engine" not in state:
            with engine_lock:
                if "engine" not in state:
                    state["engine"] = SentinelEngine()
        return state["engine"]

    @app.get("/", include_in_schema=False)
    def root() -> FileResponse:
        index = STATIC_DIR / "index.html"
        if not index.exists():
            raise HTTPException(status_code=404, detail="Dashboard not found")
        return FileResponse(index, headers={"Content-Security-Policy": DASHBOARD_CSP})

    @app.post("/api/v1/validate")
    def validate(
        action: AgentAction, sentinel: Annotated[SentinelEngine, Depends(get_engine)]
    ) -> dict[str, Any]:
        """Validate an AgentAction. Returns 200 if safe, 403 with threat intel if blocked."""
        try:
            return sentinel.validate_action(action)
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
    def metrics(
        sentinel: Annotated[SentinelEngine, Depends(get_engine)],
        limit: Annotated[
            int, Query(ge=1, le=100, description="Number of recent audit entries")
        ] = 10,
    ) -> dict[str, Any]:
        """Return aggregate counters and recent audit log entries."""
        return sentinel.get_metrics(recent_limit=limit)

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    return app


app = create_app()
