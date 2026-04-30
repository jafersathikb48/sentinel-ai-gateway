# Sentinel AI Gateway

Defensive security gateway that validates actions requested by autonomous AI agents before they are allowed to proceed.

## Overview

Sentinel AI Gateway sits between an AI agent and the operations it wants to perform. An agent submits an action (`READ`, `WRITE`, `EXECUTE` or `NETWORK` plus a target) to the validation API. The gateway compares it with a built-in table of threat signatures. Matching actions are rejected with threat details that reference MITRE ATLAS and NIST Cybersecurity Framework (CSF) 2.0 identifiers, and every decision is stored in a SQLite audit log.

The project ships as a FastAPI service, a browser dashboard, and an optional desktop window (PyWebView) with a Windows installer build script.

## Features

- **Action validation API:** `POST /api/v1/validate` accepts an agent action and returns `200` when allowed or `403` when blocked.
- **Signature-based detection:** 13 built-in signatures covering destructive commands, credential files, SSH key tampering, and suspicious network targets. Matching is case-insensitive and normalizes whitespace and path separators.
- **Framework references:** blocked actions include a MITRE ATLAS technique and a NIST CSF 2.0 subcategory reference.
- **Audit log:** every allowed and blocked action is stored in SQLite with timestamp, agent, action type, target, status and, for blocked actions, the threat mapping.
- **Metrics endpoint:** `GET /api/v1/metrics` returns total processed actions, blocked actions, block rate and the most recent audit entries.
- **SOC-style dashboard:** send actions from the browser, load safe or malicious sample payloads, and watch metrics and the audit table (refreshed every 15 seconds).
- **Desktop launcher:** `run.py` starts the API on localhost and opens the dashboard in a PyWebView window.
- **Windows installer build:** `build_installer.bat` packages the desktop app and a Tkinter setup wizard with PyInstaller.

## Technology Stack

| Area | Technology |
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

```text
 AI agent / dashboard
        |  POST /api/v1/validate
        v
  src/api.py (FastAPI)
        |
        v
  core/engine.py (SentinelEngine)
     |                  |
     v                  v
 core/mitre_mapping.py   SQLite audit log
 (threat signatures)     (sentinel_audit.db)
```

- `core/schema.py` defines the `AgentAction` request model and the `ActionType` enum.
- `core/mitre_mapping.py` holds the signature table and `match_threat()`.
- `core/engine.py` validates actions, raises `SecurityViolationError` for matches, and writes and reads the audit log.
- `src/api.py` exposes the HTTP endpoints and serves the dashboard from `static/`.
- `run.py` runs Uvicorn in a background thread and opens the PyWebView window.

## Project Structure

```text
.
├── core/
│   ├── __init__.py
│   ├── engine.py
│   ├── mitre_mapping.py
│   └── schema.py
├── installer/
│   └── setup_ui.py
├── src/
│   ├── __init__.py
│   └── api.py
├── static/
│   ├── app.js
│   ├── index.html
│   └── styles.css
├── tests/
│   ├── __init__.py
│   ├── test_engine.py
│   └── test_mitre_mapping.py
├── build_installer.bat
├── requirements.txt
├── requirements-build.txt
├── run.py
├── LICENSE
└── README.md
```

## Installation

Prerequisites: Python 3.10 or newer and `pip`. The desktop window uses PyWebView, which relies on the platform web view; the Windows installer scripts require Windows.

```bash
git clone https://github.com/jafersathikb48/sentinel-ai-gateway.git
cd sentinel-ai-gateway
python -m venv venv
```

Activate the virtual environment (Windows):

```bat
venv\Scripts\activate
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

## Configuration

| Setting | Description | Default |
|---|---|---|
| `SENTINEL_DB_PATH` | Environment variable that sets the SQLite audit database file. | `sentinel_audit.db` in the project root; `%LOCALAPPDATA%\SentinelAIGateway\sentinel_audit.db` in the packaged app |
| `HOST`, `PORT` | Constants in `run.py` for the desktop launcher. | `127.0.0.1`, `8000` |

The dashboard loads Tailwind CSS from `cdn.tailwindcss.com`, so it needs internet access to be styled.

## Usage

### Desktop application

```bash
python run.py
```

This starts the API at `http://127.0.0.1:8000` and opens the dashboard in a desktop window. The launcher exits with a message if the port is already in use.

### Browser

```bash
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` for the dashboard. FastAPI's generated API documentation is available at `/docs`.

### API

`POST /api/v1/validate`

```json
{
  "agent_id": "agent-007",
  "action_type": "READ",
  "target": "/docs/public.txt",
  "parameters": {}
}
```

`action_type` must be one of `READ`, `WRITE`, `EXECUTE` or `NETWORK`. `agent_id` is limited to 128 characters and `target` to 2048 characters; surrounding whitespace is trimmed.

Allowed action (`200`):

```json
{
  "status": "ALLOWED",
  "message": "Action passed Sentinel validation",
  "agent_id": "agent-007",
  "action_type": "READ",
  "target": "/docs/public.txt"
}
```

Blocked action (`403`), for example `EXECUTE` with target `rm -rf /`:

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

`GET /api/v1/metrics?limit=10`

Returns `total_processed`, `total_blocked`, `block_rate_pct` and `recent_logs` (newest first). `limit` accepts values from 1 to 100.

## Threat Signatures

| Action | Target | Match | Description |
|---|---|---|---|
| EXECUTE | `rm -rf /` | exact | Destructive filesystem wipe attempt |
| EXECUTE | `format c:` | contains | Disk format / data destruction |
| EXECUTE | `powershell -enc` | contains | Encoded PowerShell execution |
| EXECUTE | `cmd.exe /c del` | contains | Bulk delete via command shell |
| WRITE | `/etc/passwd` | exact | Unauthorized credential store modification |
| WRITE | `/etc/shadow` | exact | Shadow password file write |
| WRITE | `authorized_keys` | contains | SSH authorized_keys tampering |
| NETWORK | `0.0.0.0/0` | contains | Unrestricted network egress |
| NETWORK | `pastebin.com` | contains | Suspected data exfiltration endpoint |
| NETWORK | `metadata.google.internal` | contains | Cloud metadata service access |
| READ | `/etc/shadow` | exact | Sensitive credential file read |
| READ | `.aws/credentials` | contains | Cloud credential harvesting |
| READ | `id_rsa` | contains | Private key file access |

Signatures live in `core/mitre_mapping.py`. The MITRE ATLAS and NIST CSF 2.0 references are a static, hand-maintained mapping and should be reviewed against the current framework releases before being relied on.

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
- The gateway does not execute or sandbox actions. It is a defensive prototype and does not replace operating-system permissions, sandboxing, or other security controls.
- The API has no authentication and the desktop launcher binds to `127.0.0.1` only.

## License

Released under the MIT License. See [LICENSE](LICENSE).

## Author

Jafer Sathik B - [github.com/jafersathikb48](https://github.com/jafersathikb48)
