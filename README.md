<div align="center">

# Sentinel AI Gateway

**A defensive security gateway that validates the actions requested by autonomous AI agents before they are allowed to proceed, with MITRE ATLAS and NIST CSF 2.0 references and a full audit log.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE) ![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white) ![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white) ![Pydantic](https://img.shields.io/badge/Pydantic-v2-E92063?style=flat-square&logo=pydantic&logoColor=white) ![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)

[Overview](#overview) · [Features](#features) · [Architecture](#architecture) · [Getting Started](#getting-started) · [API](#api) · [Threat Signatures](#threat-signatures) · [Limitations](#limitations)

</div>

---

## Overview

Sentinel AI Gateway sits between an AI agent and the operations it wants to perform. An agent submits an action (`READ`, `WRITE`, `EXECUTE` or `NETWORK` plus a target) to the validation API. The gateway compares it with a built-in table of threat signatures.

Matching actions are rejected with threat details that reference MITRE ATLAS and NIST Cybersecurity Framework (CSF) 2.0 identifiers, and every decision is stored in a SQLite audit log.

The project ships as a FastAPI service, a browser dashboard, and an optional desktop window (PyWebView) with a Windows installer build script.

## Features

| Capability | Details |
|---|---|
| **Action validation API** | `POST /api/v1/validate` accepts an agent action and returns `200` when allowed or `403` when blocked. |
| **Signature-based detection** | 13 built-in signatures covering destructive commands, credential files, SSH key tampering and suspicious network targets. Matching is case-insensitive and normalizes whitespace and path separators. |
| **Framework references** | Blocked actions include a MITRE ATLAS technique and a NIST CSF 2.0 subcategory reference. |
| **Audit log** | Every allowed and blocked action is stored in SQLite with timestamp, agent, action type, target, status and, for blocked actions, the threat mapping. |
| **Metrics endpoint** | `GET /api/v1/metrics` returns total processed actions, blocked actions, block rate and the most recent audit entries. |
| **SOC-style dashboard** | Send actions from the browser, load safe or malicious sample payloads, and watch metrics and the audit table (refreshed every 15 seconds). |
| **Desktop launcher** | `run.py` starts the API on localhost and opens the dashboard in a PyWebView window. |
| **Windows installer build** | `build_installer.bat` packages the desktop app and a Tkinter setup wizard with PyInstaller. |

<!--
SCREENSHOTS: add your own images to docs/images/, then remove the comment markers
around this block. The dashboard has an action input panel, a threat intel feed,
metrics and an audit table.

## Screenshots

| Dashboard with audit log | A blocked action |
|---|---|
| <img src="docs/images/dashboard.png" alt="Sentinel dashboard showing metrics and the audit table"> | <img src="docs/images/blocked-action.png" alt="Dashboard showing a blocked EXECUTE action with MITRE ATLAS and NIST CSF references"> |
-->

## Tech Stack

| Area | Tools |
|---|---|
| Language | Python 3.10+ |
| API | FastAPI, Uvicorn |
| Data validation | Pydantic v2 |
| Storage | SQLite (standard library `sqlite3`) |
| Desktop shell | PyWebView |
| Dashboard | HTML, JavaScript, Tailwind CSS (loaded from the Tailwind CDN) |
| Packaging | PyInstaller, Tkinter setup wizard |
| Tests | `unittest` |

## Architecture

```mermaid
flowchart TD
  A[AI agent or dashboard] -->|POST /api/v1/validate| B[src/api.py - FastAPI]
  B --> C[core/engine.py - SentinelEngine]
  C --> D[core/mitre_mapping.py - threat signatures]
  C --> E[(SQLite audit log)]
```

### Project Structure

```text
core/
  schema.py          AgentAction request model and ActionType enum
  mitre_mapping.py   signature table and match_threat()
  engine.py          validation, SecurityViolationError, audit log read and write
src/
  api.py             HTTP endpoints; serves the dashboard from static/
static/              dashboard (index.html, app.js, styles.css)
installer/
  setup_ui.py        Tkinter setup wizard
tests/               test_engine.py, test_mitre_mapping.py
run.py               Uvicorn in a background thread plus the PyWebView window
build_installer.bat  Windows installer build
```

## Getting Started

### Prerequisites

Python 3.10 or newer and `pip`. The desktop window uses PyWebView, which relies on the platform web view; the Windows installer scripts require Windows.

### Installation

```bash
git clone https://github.com/jafersathikb48/sentinel-ai-gateway.git
cd sentinel-ai-gateway
python -m venv venv
```

Activate the virtual environment (Windows):

```bat
venv\Scripts\activate
```

On macOS/Linux: `source venv/bin/activate`

Install the dependencies:

```bash
pip install -r requirements.txt
```

### Configuration

| Setting | Description | Default |
|---|---|---|
| `SENTINEL_DB_PATH` | Environment variable that sets the SQLite audit database file. | `sentinel_audit.db` in the project root; `%LOCALAPPDATA%\SentinelAIGateway\sentinel_audit.db` in the packaged app |
| `HOST`, `PORT` | Constants in `run.py` for the desktop launcher. | `127.0.0.1`, `8000` |

> The dashboard loads Tailwind CSS from `cdn.tailwindcss.com`, so it needs internet access to be styled.

### Run

**Desktop application**

```bash
python run.py
```

This starts the API at `http://127.0.0.1:8000` and opens the dashboard in a desktop window. The launcher exits with a message if the port is already in use.

**Browser**

```bash
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` for the dashboard. FastAPI's generated API documentation is available at `/docs`.

## API

### `POST /api/v1/validate`

```json
{
  "agent_id": "agent-007",
  "action_type": "READ",
  "target": "/docs/public.txt",
  "parameters": {}
}
```

`action_type` must be one of `READ`, `WRITE`, `EXECUTE` or `NETWORK`. `agent_id` is limited to 128 characters and `target` to 2048 characters; surrounding whitespace is trimmed.

**Allowed action (`200`)**

```json
{
  "status": "ALLOWED",
  "message": "Action passed Sentinel validation",
  "agent_id": "agent-007",
  "action_type": "READ",
  "target": "/docs/public.txt"
}
```

**Blocked action (`403`)**, for example `EXECUTE` with target `rm -rf /`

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

Invalid requests (unknown action type, empty fields, oversized values) return FastAPI's standard `422` response.

### `GET /api/v1/metrics?limit=10`

Returns `total_processed`, `total_blocked`, `block_rate_pct` and `recent_logs` (newest first). `limit` accepts values from 1 to 100.

## Threat Signatures

| Action | Target | Match | Description |
|---|---|---|---|
| `EXECUTE` | `rm -rf /` | exact | Destructive filesystem wipe attempt |
| `EXECUTE` | `format c:` | contains | Disk format / data destruction |
| `EXECUTE` | `powershell -enc` | contains | Encoded PowerShell execution |
| `EXECUTE` | `cmd.exe /c del` | contains | Bulk delete via command shell |
| `WRITE` | `/etc/passwd` | exact | Unauthorized credential store modification |
| `WRITE` | `/etc/shadow` | exact | Shadow password file write |
| `WRITE` | `authorized_keys` | contains | SSH authorized_keys tampering |
| `NETWORK` | `0.0.0.0/0` | contains | Unrestricted network egress |
| `NETWORK` | `pastebin.com` | contains | Suspected data exfiltration endpoint |
| `NETWORK` | `metadata.google.internal` | contains | Cloud metadata service access |
| `READ` | `/etc/shadow` | exact | Sensitive credential file read |
| `READ` | `.aws/credentials` | contains | Cloud credential harvesting |
| `READ` | `id_rsa` | contains | Private key file access |

Signatures live in `core/mitre_mapping.py`. The MITRE ATLAS and NIST CSF 2.0 references are a static, hand-maintained mapping of indicative labels. Some are loose associations rather than exact technique matches, so verify them against the current framework releases before relying on them.

## Testing

```bash
python -m unittest discover -s tests -t .
```

The tests cover signature matching and the engine's validation and audit-log behavior.

## Building the Windows Installer

```bat
build_installer.bat
```

The script installs `requirements-build.txt`, builds the desktop application with PyInstaller into `dist\Sentinel_AI_Gateway`, and then builds `dist\Setup\Setup.exe`, which bundles that application. The setup wizard copies the application to `%LOCALAPPDATA%\Programs\Sentinel AI Gateway` and can create a Desktop shortcut.

## Limitations

- Detection is signature-based and matches strings; it does not interpret commands or resolve paths, so it can be bypassed by actions that no signature describes.
- The gateway does not execute or sandbox actions. It is a defensive prototype and does not replace operating-system permissions, sandboxing or other security controls.
- The API has no authentication and the desktop launcher binds to `127.0.0.1` only.

## License

Released under the [MIT License](LICENSE).

## Author

**Jafer Sathik B** · [@jafersathikb48](https://github.com/jafersathikb48)
