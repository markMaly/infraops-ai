"""AUD-RC residual lane: 04 cascade, 05/08/09 identity, 10 inbox, 11/15/16/17 health."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from resolver.application.use_cases.cascade_protection import cascade_protection_precheck
from resolver.grafana_incident_health import (
    grafana_integration_health,
    validate_grafana_probe_result,
)
from resolver.grafana_incident_hooks import (
    canonical_incident_fingerprint,
    normalize_alertmanager_webhook,
    write_inbox_batch,
)


class AudRc04CascadeFailClosed(unittest.TestCase):
    def test_impact_none_blocks_allow(self):
        with mock.patch(
            "resolver.application.use_cases.cascade_protection._call",
            return_value=None,
        ):
            out = cascade_protection_precheck(
                target="app",
                dependencies={"app": ["dns1"]},
                critical=[],
                management=[],
                management_verified=True,
            )
        self.assertTrue(out["blocked"])
        self.assertFalse(out["allowed"])
        self.assertIs(out["execution_authorization"], False)
        codes = {b["code"] for b in out["blocks"]}
        self.assertIn("impact_analysis_failed", codes)


class AudRc05_08_09Identity(unittest.TestCase):
    def test_canonical_fingerprint_differs_by_site(self):
        a = canonical_incident_fingerprint(
            {"alertname": "X", "site": "A", "instance": "1"}
        )
        b = canonical_incident_fingerprint(
            {"alertname": "X", "site": "B", "instance": "1"}
        )
        self.assertRegex(a, r"^[a-f0-9]{64}$")
        self.assertNotEqual(a, b)

    def test_generator_url_alone_is_not_case_id(self):
        events = normalize_alertmanager_webhook(
            {
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "fingerprint": "fp-gen-1",
                        "generatorURL": "https://grafana.example/alerting/1",
                        "labels": {"alertname": "DiskFull"},
                        "startsAt": "2024-01-01T12:00:00Z",
                    }
                ],
            },
            received=time.time(),
        )
        self.assertEqual(len(events), 1)
        self.assertNotEqual(events[0]["id"], "https://grafana.example/alerting/1")
        self.assertTrue(events[0]["id"].startswith("am-") or events[0]["id"] == "fp-gen-1")
        # With generatorURL present, case id must be hashed (not URL-only).
        self.assertTrue(events[0]["id"].startswith("am-"))
        self.assertEqual(events[0]["alert_identity"], "fp-gen-1")
        self.assertTrue(events[0]["event_identity"].startswith("evt-"))
        self.assertEqual(events[0]["starts_at"], "2024-01-01T12:00:00Z")
        self.assertEqual(events[0]["received_at"], events[0]["received"])
        self.assertIsNotNone(events[0]["processing_started_at"])


class AudRc10DurableInbox(unittest.TestCase):
    def test_atomic_write_and_pending_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            events = normalize_alertmanager_webhook(
                {
                    "status": "firing",
                    "alerts": [
                        {
                            "status": "firing",
                            "fingerprint": "fp-inbox-1",
                            "labels": {"alertname": "X"},
                            "startsAt": "INC-INBOX-1",
                        }
                    ],
                },
                received=time.time(),
            )
            path = write_inbox_batch(events, inbox=tmp, name="ok.json")
            self.assertTrue(path.is_file())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with mock.patch.dict(os.environ, {"INFRAOPS_INCIDENTS_INBOX_MAX_PENDING": "1"}):
                with self.assertRaises(ValueError) as ctx:
                    write_inbox_batch(events, inbox=tmp, name="overflow.json")
                self.assertEqual(str(ctx.exception), "inbox_pending_cap")
            rejected = list(Path(tmp).glob("rejected-*.bad"))
            self.assertTrue(rejected)


class AudRc15_16_17Health(unittest.TestCase):
    def test_probe_contract_required(self):
        bad = validate_grafana_probe_result({"hello": "world"})
        self.assertFalse(bad["probe_ok"])
        self.assertEqual(bad["contract"], "unrecognized")

        auth = validate_grafana_probe_result({"status": 401})
        self.assertFalse(auth["probe_ok"])
        self.assertIs(auth["auth_ok"], False)

        ok = validate_grafana_probe_result({"ok": True})
        self.assertTrue(ok["probe_ok"])

    def test_auth_failed_not_masked(self):
        with tempfile.TemporaryDirectory() as tmp:
            health = grafana_integration_health(
                database=Path(tmp) / "db",
                inbox=Path(tmp) / "inbox",
                probe=lambda: {"status": 401},
            )
            self.assertEqual(health["status"], "auth_failed")
            self.assertIs(health["auth_ok"], False)
            self.assertNotEqual(health["status"], "integration_unavailable")

    def test_backlog_and_infra_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Path(tmp) / "inbox"
            inbox.mkdir()
            (inbox / "stale.json").write_text("[]", encoding="utf-8")
            old = time.time() - 10_000
            os.utime(inbox / "stale.json", (old, old))
            health = grafana_integration_health(
                database=Path(tmp) / "db",
                inbox=inbox,
                probe=lambda: {"ok": True},
                last_worker_heartbeat_at=time.time() - 10_000,
                stale_after_seconds=60,
            )
            self.assertIn("backlog", health)
            self.assertGreaterEqual(health["backlog"]["pending_event_batches"], 1)
            self.assertTrue(health["backlog"]["stalled_worker"])
            self.assertEqual(health["grafana_zero_alerts_means_healthy"], False)
            self.assertIn(health["infra_health_class"], ("Unknown", "Stale", "Partial", "Degraded", "Critical", "Healthy"))
            self.assertNotEqual(health["infra_health_class"], "Healthy")


if __name__ == "__main__":
    unittest.main()
