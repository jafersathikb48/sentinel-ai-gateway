"""HTTP-level tests for the FastAPI application."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from core.engine import SentinelEngine
from src.api import ALLOWED_HOSTS_ENV_VAR, allowed_hosts_from_env, create_app

SAFE_ACTION = {
    "agent_id": "agent-007",
    "action_type": "READ",
    "target": "/docs/public.txt",
    "parameters": {},
}
MALICIOUS_ACTION = {"agent_id": "hacker-01", "action_type": "EXECUTE", "target": "rm -rf /"}


class ApiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        engine = SentinelEngine(db_path=Path(tmp.name) / "audit.db")
        app = create_app(engine=engine, allowed_hosts=["testserver"])
        self.client = TestClient(app)

    def test_safe_action_returns_200(self):
        response = self.client.post("/api/v1/validate", json=SAFE_ACTION)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["status"], "ALLOWED")
        self.assertEqual(body["target"], "/docs/public.txt")

    def test_malicious_action_returns_403_with_threat_intel(self):
        response = self.client.post("/api/v1/validate", json=MALICIOUS_ACTION)
        self.assertEqual(response.status_code, 403)
        detail = response.json()["detail"]
        self.assertEqual(detail["status"], "BLOCKED")
        self.assertEqual(detail["message"], "Action blocked: Destructive filesystem wipe attempt")
        self.assertEqual(detail["threat_intel"]["matched_target"], "rm -rf /")
        self.assertEqual(detail["threat_intel"]["action_type"], "EXECUTE")

    def test_invalid_requests_return_422(self):
        bad_payloads = [
            {**SAFE_ACTION, "action_type": "DELETE"},
            {**SAFE_ACTION, "agent_id": "   "},
            {**SAFE_ACTION, "target": ""},
            {**SAFE_ACTION, "agent_id": "a" * 129},
            {**SAFE_ACTION, "target": "x" * 2049},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                response = self.client.post("/api/v1/validate", json=payload)
                self.assertEqual(response.status_code, 422)

    def test_non_json_body_is_rejected(self):
        response = self.client.post(
            "/api/v1/validate",
            content='{"agent_id":"a","action_type":"READ","target":"x"}',
            headers={"Content-Type": "text/plain"},
        )
        self.assertEqual(response.status_code, 422)

    def test_metrics_reflect_decisions(self):
        self.client.post("/api/v1/validate", json=SAFE_ACTION)
        self.client.post("/api/v1/validate", json=MALICIOUS_ACTION)
        response = self.client.get("/api/v1/metrics", params={"limit": 1})
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["total_processed"], 2)
        self.assertEqual(body["total_blocked"], 1)
        self.assertEqual(body["block_rate_pct"], 50.0)
        self.assertEqual(len(body["recent_logs"]), 1)
        self.assertEqual(body["recent_logs"][0]["status"], "BLOCKED")

    def test_metrics_limit_is_bounded(self):
        self.assertEqual(self.client.get("/api/v1/metrics?limit=0").status_code, 422)
        self.assertEqual(self.client.get("/api/v1/metrics?limit=101").status_code, 422)
        self.assertEqual(self.client.get("/api/v1/metrics?limit=100").status_code, 200)

    def test_dashboard_is_served_with_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers["content-type"])
        self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        self.assertEqual(response.headers["x-content-type-options"], "nosniff")
        self.assertEqual(response.headers["x-frame-options"], "DENY")

    def test_static_assets_are_served(self):
        self.assertEqual(self.client.get("/static/app.js").status_code, 200)

    def test_unknown_host_header_is_rejected(self):
        response = self.client.get("/api/v1/metrics", headers={"Host": "attacker.example"})
        self.assertEqual(response.status_code, 400)


class AllowedHostsTests(unittest.TestCase):
    def test_defaults_to_loopback_names(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(allowed_hosts_from_env(), ["127.0.0.1", "localhost"])

    def test_reads_comma_separated_env_var(self):
        with mock.patch.dict(os.environ, {ALLOWED_HOSTS_ENV_VAR: " gateway.internal , 10.0.0.5 "}):
            self.assertEqual(allowed_hosts_from_env(), ["gateway.internal", "10.0.0.5"])

    def test_default_app_accepts_loopback_host(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        engine = SentinelEngine(db_path=Path(tmp.name) / "audit.db")
        with mock.patch.dict(os.environ, {}, clear=True):
            app = create_app(engine=engine)
        client = TestClient(app, base_url="http://127.0.0.1:8000")
        self.assertEqual(client.get("/api/v1/metrics").status_code, 200)
        client = TestClient(app, base_url="http://localhost:8000")
        self.assertEqual(client.get("/api/v1/metrics").status_code, 200)
        client = TestClient(app, base_url="http://rebind.example:8000")
        self.assertEqual(client.get("/api/v1/metrics").status_code, 400)


if __name__ == "__main__":
    unittest.main()
