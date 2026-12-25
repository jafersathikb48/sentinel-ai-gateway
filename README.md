# Sentinel AI Gateway

[![CI](https://img.shields.io/github/actions/workflow/status/jafersathikb48/sentinel-ai-gateway/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/jafersathikb48/sentinel-ai-gateway/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE) ![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white) ![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white) ![Pydantic](https://img.shields.io/badge/Pydantic-v2-E92063?style=flat-square&logo=pydantic&logoColor=white) ![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)

A small gateway that checks what an AI agent is about to do before letting it happen. The agent sends an action (`READ`, `WRITE`, `EXECUTE` or `NETWORK`, plus a target) to the validation API, and the gateway compares it against a table of threat signatures.

If something matches, the action is rejected with details that point to a MITRE ATLAS technique and a NIST CSF 2.0 subcategory. Every decision, allowed or blocked, goes into a SQLite audit log. It comes as a FastAPI service with a browser dashboard, plus an optional desktop window (PyWebView) and a script that builds a Windows installer.

<img src="docs/images/dashboard.png" alt="Sentinel dashboard showing a blocked action, metrics and the audit table">

## What it does

`POST /api/v1/validate` takes an agent action and returns `200` if it's allowed or `403` if it's blocked. There are 14 built-in signatures covering destructive commands, credential files, SSH key tampering and suspicious network targets. Matching ignores case, normalises whitespace and path separators, and resolves `//`, `.` and `..` segments, so tricks like `/etc/../etc/shadow` still get caught.

The audit log stores the timestamp, agent, action type, target and status of every action, and the threat mapping for blocked ones. `GET /api/v1/metrics` returns totals, the block rate and the latest audit entries.

The dashboard lets you send actions from the browser, load safe or malicious sample payloads, and watch the metrics and audit table (it refreshes every 15 seconds).

By default the API only accepts `127.0.0.1` and `localhost` as the `Host` header. Every response sets `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`, and the dashboard is served with a Content Security Policy.

## How it works

```mermaid
flowchart TD
  A[AI agent or dashboard] -->|POST /api/v1/validate| B[src/api.py - FastAPI]
  B --> C[core/engine.py - SentinelEngine]
  C --> D[core/mitre_mapping.py - threat signatures]
  C --> E[(SQLite audit log)]
```

```text
core/
  schema.py          AgentAction request model and ActionType enum
  mitre_mapping.py   signature table and match_threat()
  engine.py          validation, SecurityViolationError, audit log read and write
src/
  api.py             create_app(): HTTP endpoints, host allowlist, security headers; serves static/
static/              dashboard (index.html, app.js, styles.css)
installer/
  setup_ui.py        Tkinter setup wizard
tests/               test_api.py, test_engine.py, test_mitre_mapping.py
run.py               Uvicorn in a background thread plus the PyWebView window
build_installer.bat  Windows installer build
pyproject.toml       Ruff and mypy configuration
.github/workflows/   CI (lint, type check, tests)
```

Built with Python 3.10+, FastAPI, Uvicorn, Pydantic v2, the standard library `sqlite3`, PyWebView, and a plain HTML/JS dashboard styled with Tailwind from its CDN. The installer uses PyInstaller and a Tkinter wizard.

## Running it

You need Python 3.10 or newer. The desktop window uses the platform's web view through PyWebView, and the installer scripts only work on Windows.

```bash
git clone https://github.com/jafersathikb48/sentinel-ai-gateway.git
cd sentinel-ai-gateway
python -m venv venv
venv\Scripts\activate          # macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
```

`python run.py` starts the API on `http://127.0.0.1:8000` and opens the dashboard in a desktop window. It exits with a message if the port is already taken.

To use it in a browser instead:

```bash
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000`. FastAPI's generated docs are at `/docs`. The dashboard pulls Tailwind from `cdn.tailwindcss.com`, so it needs internet access to look right.

Two environment variables change behaviour. `SENTINEL_DB_PATH` sets the audit database file; the default is `sentinel_audit.db` in the project root, or `%LOCALAPPDATA%\SentinelAIGateway\sentinel_audit.db` in the packaged app. `SENTINEL_ALLOWED_HOSTS` is a comma-separated list of accepted `Host` values (default `127.0.0.1,localhost`). Anything else gets a `400`, which stops web pages from reaching the local gateway through DNS rebinding. If you serve it under another hostname, add it there. The desktop launcher's `HOST` and `PORT` are constants in `run.py` (`127.0.0.1` and `8000`).

## API

`POST /api/v1/validate`:

```json
{
  "agent_id": "agent-007",
  "action_type": "READ",
  "target": "/docs/public.txt",
  "parameters": {}
}
```

`action_type` has to be `READ`, `WRITE`, `EXECUTE` or `NETWORK`. `agent_id` can be up to 128 characters and `target` up to 2048, and surrounding whitespace is trimmed.

An allowed action returns `200`:

```json
{
  "status": "ALLOWED",
  "message": "Action passed Sentinel validation",
  "agent_id": "agent-007",
  "action_type": "READ",
  "target": "/docs/public.txt"
}
```

A blocked one, say `EXECUTE` with target `rm -rf /`, returns `403`:

```json
{
  "detail": {
    "status": "BLOCKED",
    "message": "Action blocked: Destructive filesystem wipe attempt",
    "threat_intel": {
      "MITRE_ATLAS": "AML.T0012 (Valid Accounts)",
      "NIST_CSF": "PR.AA-05 (Access Permissions)",
      "description": "Destructive filesystem wipe attempt",
      "matched_target": "rm -rf /",
      "action_type": "EXECUTE"
    }
  }
}
```

Bad requests (unknown action type, empty fields, values too long) get FastAPI's usual `422`.

`GET /api/v1/metrics?limit=10` returns `total_processed`, `total_blocked`, `block_rate_pct` and `recent_logs`, newest first. `limit` can be 1 to 100.

## Signatures

| Action | Target | Match | Description |
|---|---|---|---|
| `EXECUTE` | `rm -rf /` | regex | Destructive filesystem wipe attempt |
| `EXECUTE` | `format c:` | contains | Disk format / data destruction |
| `EXECUTE` | `powershell -enc` | regex | Encoded PowerShell execution |
| `EXECUTE` | `cmd.exe /c del` | contains | Bulk delete via command shell |
| `WRITE` | `/etc/passwd` | exact | Unauthorized credential store modification |
| `WRITE` | `/etc/shadow` | exact | Shadow password file write |
| `WRITE` | `authorized_keys` | contains | SSH authorized_keys tampering |
| `NETWORK` | `0.0.0.0/0` | contains | Unrestricted network egress |
| `NETWORK` | `pastebin.com` | contains | Suspected data exfiltration endpoint |
| `NETWORK` | `metadata.google.internal` | contains | Cloud metadata service access |
| `NETWORK` | `169.254.169.254` | contains | Cloud metadata service access (link-local address) |
| `READ` | `/etc/shadow` | exact | Sensitive credential file read |
| `READ` | `.aws/credentials` | contains | Cloud credential harvesting |
| `READ` | `id_rsa` | contains | Private key file access |

`exact` compares the whole target, `contains` looks for the text anywhere in it, and `regex` searches with a pattern. The `rm -rf /` pattern catches any `rm` aimed at the filesystem root (`sudo rm -rf /`, `rm -fr /*`, `rm -rf / --no-preserve-root`) but lets `rm -rf /tmp/build` through. The PowerShell one catches `powershell` or `pwsh` with any abbreviation of `-EncodedCommand` (`-e`, `-ec`, `-enc` and so on).

The signatures are in `core/mitre_mapping.py`. The MITRE ATLAS and NIST CSF 2.0 labels are a hand-maintained mapping I put together, and some are loose associations rather than exact technique matches. Check them against the current framework releases before relying on them.

## Tests

```bash
pip install -r requirements-dev.txt
python -m unittest discover -s tests -t .
ruff check .
ruff format --check .
mypy
```

The dev requirements add `httpx`, Ruff and mypy on top of the runtime ones. GitHub Actions runs the same checks on Python 3.10 and 3.13 for every push and pull request.

The tests cover signature matching (including bypass attempts like `/etc/../etc/shadow` and `sudo rm -rf /`), the engine's validation and audit logging, and the HTTP API: status codes, validation errors, metrics, security headers and host checks.

## Windows installer

```bat
build_installer.bat
```

This installs `requirements-build.txt`, builds the desktop app with PyInstaller into `dist\Sentinel_AI_Gateway`, then builds `dist\Setup\Setup.exe` around it. The setup wizard copies the app to `%LOCALAPPDATA%\Programs\Sentinel AI Gateway` and can add a Desktop shortcut.

## Limitations

Detection is plain string and pattern matching. It doesn't interpret commands, and it doesn't resolve symlinks or relative paths against a real filesystem, so anything no signature describes gets through.

The gateway doesn't run or sandbox actions. It's a defensive prototype and doesn't replace OS permissions, sandboxing or other security controls.

There's no authentication on the API. It's meant to run on the same machine as the agent: the launcher and the `uvicorn` command above bind to `127.0.0.1`, and the `Host` allowlist rejects requests for other names.

Only `action_type` and `target` are checked. The `parameters` object is accepted but not inspected or stored.

If the audit log can't be written, the request fails with `500` rather than being let through.

## License

[MIT](LICENSE). Made by [Jafer Sathik B](https://github.com/jafersathikb48).
