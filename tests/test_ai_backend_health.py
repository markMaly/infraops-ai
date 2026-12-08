import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.ai_backend_health import probe_configured_backends, snapshot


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


if __name__ == "__main__":
    unittest.main()
