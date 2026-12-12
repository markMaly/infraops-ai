import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from resolver.ai_backend_health import (
    normalize_probe,
    probe_configured_backends,
    prometheus_lines,
    record_probe,
    snapshot,
)


class AiBackendHealthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "agent.sqlite"

    def test_local_probe_persists_and_snapshots(self):
        with patch(
            "resolver.ai_backend_health.local_ai_probe",
            return_value={"status": "model_available", "latency_ms": 12},
        ):
            with patch.dict("os.environ", {"OPENAI_API_KEY": ""}, clear=False):
                result = probe_configured_backends(self.path, endpoint="http://127.0.0.1:1", model="m", now=1000)
        self.assertEqual(result["local"]["status"], "model_available")
        self.assertEqual(result["cloud"]["status"], "not_configured")
        view = snapshot(self.path, now=1000)
        self.assertEqual(view["backends"]["local"]["status"], "model_available")
        self.assertTrue(view["backends"]["local"]["fresh"])
        with sqlite3.connect(self.path) as db:
            raw = db.execute("SELECT result FROM ai_backend_health WHERE backend='local'").fetchone()[0]
        self.assertNotIn("token", raw)
        self.assertNotIn("OPENAI", raw)
        metrics = prometheus_lines(self.path, now=1000)
        self.assertIn('infraops_ai_backend_model_list_up{backend="local"} 1', metrics)
        self.assertIn('infraops_ai_backend_inference_up{backend="local"} 0', metrics)

    def test_monotonic_observation_and_concurrent_writers(self):
        record_probe(self.path, "local", {"status": "model_available", "latency_ms": 5}, now=2000)
        older = record_probe(self.path, "local", {"status": "endpoint_unavailable", "error_type": "TimeoutError"}, now=1500)
        self.assertEqual(older["status"], "model_available")
        view = snapshot(self.path, now=2000)
        self.assertEqual(view["backends"]["local"]["status"], "model_available")
        self.assertEqual(view["backends"]["local"]["observed"], 2000)

        def writer(stamp, status):
            return record_probe(self.path, "cloud", {"status": status}, now=stamp)["observed"]

        with ThreadPoolExecutor(max_workers=4) as pool:
            stamps = list(pool.map(lambda item: writer(*item), [
                (3000, "not_configured"),
                (3100, "configured_unverified"),
                (2900, "unavailable"),
                (3200, "not_configured"),
            ]))
        self.assertEqual(max(stamps), snapshot(self.path, now=3200)["backends"]["cloud"]["observed"])

    def test_malformed_rows_are_unverified(self):
        with sqlite3.connect(self.path) as db:
            db.execute(
                """CREATE TABLE ai_backend_health (
                    backend TEXT PRIMARY KEY,
                    observed REAL NOT NULL,
                    result TEXT NOT NULL
                )"""
            )
            db.execute(
                "INSERT INTO ai_backend_health VALUES (?,?,?)",
                ("local", 1000, json.dumps({"backend": "local", "status": "healthy", "observed": 1000})),
            )
        view = snapshot(self.path, now=1000)
        self.assertEqual(view["backends"]["local"]["status"], "unverified")
        self.assertFalse(view["backends"]["local"]["fresh"])

    def test_normalize_rejects_inference_claim_from_models_list(self):
        payload = normalize_probe(
            "local",
            {"status": "model_available", "latency_ms": 1, "inference_ok": True},
            observed=10,
        )
        self.assertEqual(payload["status"], "unverified")

    def test_cloud_requires_enrollment_for_more_than_unverified(self):
        with patch.dict("os.environ", {"OPENAI_API_KEY": "sk-test"}, clear=False):
            result = probe_configured_backends(self.path, endpoint="", model="", now=1000)
        self.assertEqual(result["cloud"]["status"], "configured_unverified")
        with patch.dict(
            "os.environ",
            {
                "OPENAI_API_KEY": "sk-test",
                "INFRAOPS_CLOUD_AI_HEALTH_ENROLLMENT": json.dumps({
                    "endpoint": "https://api.example.test/v1",
                    "enrollment_id": "cloud-1",
                }),
            },
            clear=False,
        ):
            result = probe_configured_backends(self.path, endpoint="", model="", now=1001)
        self.assertEqual(result["cloud"]["status"], "endpoint_enrolled_unverified")


if __name__ == "__main__":
    unittest.main()
