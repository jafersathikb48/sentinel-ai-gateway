"""PyWebView + Uvicorn desktop launcher for Sentinel AI Gateway."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
from pathlib import Path

# Windowed (no-console) builds have no stdout/stderr, which breaks log output.
for _stream_name in ("stdout", "stderr"):
    if getattr(sys, _stream_name) is None:
        # Kept open for the life of the process, so no context manager.
        setattr(sys, _stream_name, open(os.devnull, "w"))  # noqa: SIM115

import uvicorn  # noqa: E402
import webview  # noqa: E402

# Ensure the project root is on sys.path for `core` / `src` imports
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.api import app  # noqa: E402

HOST = "127.0.0.1"
PORT = 8000
URL = f"http://{HOST}:{PORT}"


def port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def wait_for_server(server: uvicorn.Server, timeout: float = 30.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if server.started:
            return True
        time.sleep(0.1)
    return False


def main() -> None:
    if port_in_use(HOST, PORT):
        print(
            f"Port {PORT} is already in use on {HOST}. Close the other application and retry.",
            file=sys.stderr,
        )
        sys.exit(1)

    server = uvicorn.Server(uvicorn.Config(app, host=HOST, port=PORT, log_level="info"))
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    if not wait_for_server(server):
        print(f"Failed to start server at {URL}", file=sys.stderr)
        server.should_exit = True
        sys.exit(1)

    print(f"Sentinel AI Gateway is running at {URL}")
    webview.create_window(
        "Sentinel AI Gateway",
        URL,
        width=1280,
        height=800,
        min_size=(960, 600),
    )
    try:
        webview.start()
    finally:
        server.should_exit = True
        server_thread.join(timeout=5)


if __name__ == "__main__":
    main()
