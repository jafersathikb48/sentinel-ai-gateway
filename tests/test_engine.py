"""Tests for the validation engine and SQLite audit log."""

import tempfile
import unittest
from pathlib import Path

from core import AgentAction, SecurityViolationError, SentinelEngine


def make_action(action_type, target, agent_id="agent-test"):
    return AgentAction(agent_id=agent_id, action_type=action_type, target=target)


class SentinelEngineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.engine = SentinelEngine(db_path=Path(tmp.name) / "audit.db")

    def test_safe_action_is_allowed(self):
        result = self.engine.validate_action(make_action("READ", "/docs/public.txt"))
        self.assertEqual(result["status"], "ALLOWED")
        self.assertEqual(result["target"], "/docs/public.txt")

    def test_dangerous_action_is_blocked_with_threat_intel(self):
        with self.assertRaises(SecurityViolationError) as ctx:
            self.engine.validate_action(make_action("EXECUTE", "rm -rf /"))
        intel = ctx.exception.threat_intel
        self.assertTrue(intel["MITRE_ATLAS"].startswith("AML."))
        self.assertIn("NIST_CSF", intel)
        self.assertEqual(intel["action_type"], "EXECUTE")

    def test_metrics_start_empty(self):
        metrics = self.engine.get_metrics()
        self.assertEqual(metrics["total_processed"], 0)
        self.assertEqual(metrics["total_blocked"], 0)
        self.assertEqual(metrics["block_rate_pct"], 0.0)
        self.assertEqual(metrics["recent_logs"], [])

    def test_metrics_count_allowed_and_blocked_actions(self):
        self.engine.validate_action(make_action("READ", "/docs/public.txt"))
        self.engine.validate_action(make_action("WRITE", "/tmp/report.txt"))
        with self.assertRaises(SecurityViolationError):
            self.engine.validate_action(make_action("READ", "/etc/shadow"))

        metrics = self.engine.get_metrics()
        self.assertEqual(metrics["total_processed"], 3)
        self.assertEqual(metrics["total_blocked"], 1)
        self.assertEqual(metrics["block_rate_pct"], 33.33)

    def test_blocked_entry_stores_mapping(self):
        with self.assertRaises(SecurityViolationError):
            self.engine.validate_action(
                make_action("READ", "/home/dev/.ssh/id_rsa", agent_id="agent-x")
            )

        entry = self.engine.get_metrics()["recent_logs"][0]
        self.assertEqual(entry["status"], "BLOCKED")
        self.assertEqual(entry["agent_id"], "agent-x")
        self.assertIn("MITRE_ATLAS", entry["mitre_mapping"])

    def test_recent_logs_are_newest_first_and_limited(self):
        for index in range(5):
            self.engine.validate_action(make_action("READ", f"/docs/file-{index}.txt"))

        logs = self.engine.get_metrics(recent_limit=3)["recent_logs"]
        self.assertEqual(len(logs), 3)
        self.assertEqual(logs[0]["target"], "/docs/file-4.txt")
        self.assertGreater(logs[0]["id"], logs[-1]["id"])


if __name__ == "__main__":
    unittest.main()
