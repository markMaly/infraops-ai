"""UX-19 unblock: authenticated HTTP → preserved inbox hooks (no parallel DB)."""
from __future__ import annotations

import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from resolver.grafana_incident_hooks import intelligence_extension_points
from tests.helpers.grafana_webhook_receiver import (
    HERMETIC_WEBHOOK_PATH,
    start_hermetic_webhook_receiver,
)


class GrafanaWebhookHttpInboxTests(unittest.TestCase):
    def test_auth_http_writes_inbox_via_hooks_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "incidents-inbox"
            token = "secret-wh-http-inbox-test-token-32c"
            state, server, base = start_hermetic_webhook_receiver(inbox, token=token)
            self.addCleanup(server.graceful_stop)
            url = base + HERMETIC_WEBHOOK_PATH
            payload = {
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "fingerprint": "fp-http-e2e-1",
                        "labels": {"alertname": "WebhookHttpProbe", "severity": "warning"},
                        "startsAt": "INC-HTTP-E2E-1",
                    }
                ],
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
                body = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(body.get("ok"))
            self.assertEqual(body.get("path"), "hooks→inbox")
            self.assertIs(body.get("parallel_db"), False)
            self.assertEqual(len(state.batches), 1)
            batch = Path(state.batches[0])
            self.assertTrue(batch.is_file())
            self.assertEqual(batch.parent, inbox)
            events = json.loads(batch.read_text(encoding="utf-8"))
            self.assertEqual(events[0]["fingerprint"], "fp-http-e2e-1")
            self.assertEqual(events[0]["status"], "firing")
            self.assertIsNotNone(state.last_latency_ms)

    def test_rejects_missing_bearer(self):
        with tempfile.TemporaryDirectory() as tmp:
            state, server, base = start_hermetic_webhook_receiver(
                tmp, token="secret-wh-http-inbox-test-token-32c"
            )
            self.addCleanup(server.graceful_stop)
            req = urllib.request.Request(
                base + HERMETIC_WEBHOOK_PATH,
                data=b'{"status":"firing","alerts":[]}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            self.assertEqual(state.auth_failures, 1)
            self.assertEqual(list(Path(tmp).glob("*.json")), [])

    def test_extension_points_advertise_preserved_inbox_contract(self):
        points = intelligence_extension_points()
        self.assertEqual(points["inbox_path_default"], "/data/incidents-inbox")
        self.assertEqual(points["hermetic_webhook_path"], HERMETIC_WEBHOOK_PATH)
        self.assertEqual(points["webhook_http_path"], "/grafana-webhook")
        self.assertTrue(points["webhook_http_in_runtime"])
        self.assertIn("INFRAOPS_INTEGRATION_ADMIN_TOKEN", " ".join(points["do_not_use_for_alerts"]))


if __name__ == "__main__":
    unittest.main()
