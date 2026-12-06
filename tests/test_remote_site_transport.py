"""BUG-220: signed remote-site observation transport (observations only, no writes)."""
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from resolver.remote_site_agent import (
    ingest_signed_observations,
    remote_site_agent_enrollment,
    remote_site_agent_snapshot,
    verify_agent_observation_mac,
)


def _body(events, connectivity_up):
    return json.dumps(
        {"connectivity_up": connectivity_up, "events": events},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _mac(secret, agent_id, events, connectivity_up):
    body = _body(events, connectivity_up)
    material = agent_id.encode("utf-8") + b"\n" + body
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


class RemoteSiteTransportTests(unittest.TestCase):
    def setUp(self):
        self.secret = "transport-test-secret"
        self.enrollment = remote_site_agent_enrollment([
            {"agent_id": "malachov-agent", "site_id": "malachov", "write_authority_enrolled": False},
        ])
        self.agent_id = "malachov-agent"

    def test_good_mac_accepts_observation(self):
        events = [{"kind": "observation", "payload": {"ok": True}}]
        mac = _mac(self.secret, self.agent_id, events, True)
        self.assertTrue(
            verify_agent_observation_mac(
                self.secret,
                self.agent_id,
                _body(events, True),
                mac,
            )
        )
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            result = ingest_signed_observations(
                db,
                self.enrollment,
                self.agent_id,
                events,
                True,
                secret=self.secret,
                mac=mac,
                now=100,
            )
            self.assertEqual(len(result["buffered"]), 1)
            self.assertEqual(result["rejected_writes"], [])
            self.assertFalse(result["automatic_write_replay"])
            snap = remote_site_agent_snapshot(db, 100)
            self.assertEqual(len(snap["agents"]), 1)
            self.assertEqual(snap["agents"][0]["agent_id"], self.agent_id)
            self.assertFalse(snap["automatic_write_replay"])

    def test_bad_mac_rejects(self):
        events = [{"kind": "health", "payload": {}}]
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            with self.assertRaises(ValueError):
                ingest_signed_observations(
                    db,
                    self.enrollment,
                    self.agent_id,
                    events,
                    False,
                    secret=self.secret,
                    mac="0" * 64,
                    now=110,
                )
            self.assertEqual(remote_site_agent_snapshot(db, 110)["agents"], [])

    def test_missing_secret_rejects(self):
        events = [{"kind": "observation", "payload": {}}]
        mac = _mac(self.secret, self.agent_id, events, True)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            with self.assertRaises(ValueError):
                ingest_signed_observations(
                    db,
                    self.enrollment,
                    self.agent_id,
                    events,
                    True,
                    secret="",
                    mac=mac,
                    now=120,
                )

    def test_write_kind_still_rejected(self):
        events = [
            {"kind": "observation", "payload": {"ok": True}},
            {"kind": "infrastructure_write", "payload": {"cmd": "set"}},
        ]
        mac = _mac(self.secret, self.agent_id, events, False)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            result = ingest_signed_observations(
                db,
                self.enrollment,
                self.agent_id,
                events,
                False,
                secret=self.secret,
                mac=mac,
                now=130,
            )
            self.assertEqual(len(result["buffered"]), 1)
            self.assertEqual(len(result["rejected_writes"]), 1)
            self.assertEqual(result["rejected_writes"][0]["kind"], "infrastructure_write")
            self.assertFalse(result["automatic_write_replay"])
            snap = remote_site_agent_snapshot(db, 130)
            self.assertFalse(snap["automatic_write_replay"])
            self.assertEqual(len(snap["agents"][0]["rejected_writes"]), 1)


if __name__ == "__main__":
    unittest.main()
