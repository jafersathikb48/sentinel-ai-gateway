"""Sentinel validation engine and SQLite audit logger."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from .mitre_mapping import match_threat
from .schema import AgentAction

DB_PATH_ENV_VAR = "SENTINEL_DB_PATH"
DB_FILE_NAME = "sentinel_audit.db"
MAX_RECENT_LIMIT = 100


def default_db_path() -> Path:
    """Resolve where the audit database is stored.

    Order of precedence: the ``SENTINEL_DB_PATH`` environment variable, a
    per-user data directory when running as a packaged executable, and the
    project root when running from source.
    """
    override = os.environ.get(DB_PATH_ENV_VAR)
    if override:
        return Path(override).expanduser()
    if getattr(sys, "frozen", False):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        return Path(base) / "SentinelAIGateway" / DB_FILE_NAME
    return Path(__file__).resolve().parent.parent / DB_FILE_NAME


class SecurityViolationError(Exception):
    """Raised when an AgentAction matches a known dangerous signature."""

    def __init__(self, message: str, threat_intel: Dict[str, Any]):
        super().__init__(message)
        self.threat_intel = threat_intel
        self.message = message


class SentinelEngine:
    """Validates agent actions against MITRE ATLAS / NIST CSF signatures and audits all decisions."""

    def __init__(self, db_path: Optional[Path | str] = None):
        self.db_path = Path(db_path) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, commit on success, roll back on error, and always close it."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._session() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    mitre_mapping TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_status ON audit_log (status)")

    def _log(
        self,
        action: AgentAction,
        status: str,
        mitre_mapping: Optional[Dict[str, Any]] = None,
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat()
        mapping_json = json.dumps(mitre_mapping) if mitre_mapping else None
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO audit_log
                    (timestamp, agent_id, action_type, target, status, mitre_mapping)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    action.agent_id,
                    action.action_type.value,
                    action.target,
                    status,
                    mapping_json,
                ),
            )

    def validate_action(self, action: AgentAction) -> Dict[str, Any]:
        """
        Validate an AgentAction.

        Returns a success payload when allowed.
        Raises SecurityViolationError when blocked (after logging BLOCKED).
        """
        threat = match_threat(action.action_type.value, action.target)

        if threat:
            intel = {
                "MITRE_ATLAS": threat["MITRE_ATLAS"],
                "NIST_CSF": threat["NIST_CSF"],
                "description": threat.get("description", "Security policy violation"),
                "matched_target": threat["target"],
                "action_type": threat["action_type"],
            }
            self._log(action, "BLOCKED", intel)
            raise SecurityViolationError(
                f"Action blocked: {intel['description']}",
                threat_intel=intel,
            )

        self._log(action, "ALLOWED", None)
        return {
            "status": "ALLOWED",
            "message": "Action passed Sentinel validation",
            "agent_id": action.agent_id,
            "action_type": action.action_type.value,
            "target": action.target,
        }

    def get_metrics(self, recent_limit: int = 10) -> Dict[str, Any]:
        """Return aggregate metrics and the most recent audit rows."""
        limit = max(1, min(int(recent_limit), MAX_RECENT_LIMIT))
        with self._session() as conn:
            counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS blocked
                FROM audit_log
                """
            ).fetchone()
            rows = conn.execute(
                """
                SELECT id, timestamp, agent_id, action_type, target, status, mitre_mapping
                FROM audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        total = counts["total"]
        blocked = counts["blocked"]

        recent: List[Dict[str, Any]] = []
        for row in rows:
            mapping = None
            if row["mitre_mapping"]:
                try:
                    mapping = json.loads(row["mitre_mapping"])
                except json.JSONDecodeError:
                    mapping = {"raw": row["mitre_mapping"]}
            recent.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "agent_id": row["agent_id"],
                    "action_type": row["action_type"],
                    "target": row["target"],
                    "status": row["status"],
                    "mitre_mapping": mapping,
                }
            )

        block_rate = round((blocked / total) * 100, 2) if total else 0.0
        return {
            "total_processed": total,
            "total_blocked": blocked,
            "block_rate_pct": block_rate,
            "recent_logs": recent,
        }
