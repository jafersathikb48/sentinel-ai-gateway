"""Sentinel validation engine and SQLite audit logger."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Optional

# Persist audit DB next to the project root (parent of core/)
_DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "sentinel_audit.db"


class SentinelEngine:
    """Validates agent actions against MITRE ATLAS / NIST CSF signatures and audits all decisions."""

    def __init__(self, db_path: Optional[Path | str] = None):
        self.db_path = Path(db_path) if db_path else _DEFAULT_DB_PATH
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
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
            conn.commit()
