"""BUG-220: signed remote-site observation transport (observations only, no writes)."""
import hashlib
import hmac
import json
import tempfile
import unittest
from pathlib import Path

from resolver.remote_site_agent import (
    _canonical_observation_body,
    ingest_signed_observations,
    remote_site_agent_enrollment,
    remote_site_agent_snapshot,
    verify_agent_observation_mac,
)


def _mac(secret, agent_id, events, connectivity_up, *, observed, nonce):
    body = _canonical_observation_body(events, connectivity_up, observed=observed, nonce=nonce)
    material = agent_id.encode("utf-8") + b"\n" + body
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


class RemoteSiteTransportTests(unittest.TestCase):
    def setUp(self):
        self.secret = "transport-test-secret"
        self.enrollment = remote_site_agent_enrollment([
            {"agent_id": "malachov-agent", "site_id": "malachov", "write_authority_enrolled": False},
        ])
        self.agent_id = "malachov-agent"

    def test_write_authority_enrollment_true_rejected(self):
        with self.assertRaises(ValueError):
            remote_site_agent_enrollment([
                {"agent_id": "malachov-agent", "site_id": "malachov", "write_authority_enrolled": True},
            ])

    def test_good_mac_accepts_observation(self):
        events = [{"kind": "observation", "payload": {"ok": True}}]
        observed, nonce = 100.0, "nonce-good-01"
        mac = _mac(self.secret, self.agent_id, events, True, observed=observed, nonce=nonce)
        self.assertTrue(
            verify_agent_observation_mac(
                self.secret,
                self.agent_id,
                _canonical_observation_body(events, True, observed=observed, nonce=nonce),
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
                observed=observed,
                nonce=nonce,
            )
            self.assertEqual(len(result["buffered"]), 1)
            self.assertEqual(result["rejected_writes"], [])
            self.assertFalse(result["automatic_write_replay"])
            snap = remote_site_agent_snapshot(db, 100)
            self.assertEqual(len(snap["agents"]), 1)
            self.assertEqual(snap["agents"][0]["agent_id"], self.agent_id)
            self.assertFalse(snap["automatic_write_replay"])

    def test_rotation_and_revocation_hide_cached_evidence(self):
        secret="a"*32
        events=[{"kind":"health","payload":{}}]
        mac=_mac(secret,self.agent_id,events,True,observed=100,nonce="nonce-rotation")
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            ingest_signed_observations(db,self.enrollment,self.agent_id,events,True,secret=secret,mac=mac,now=100,observed=100,nonce="nonce-rotation")
            snap=remote_site_agent_snapshot(db,101,enrollment=self.enrollment,keys={self.agent_id:secret})
            self.assertEqual(len(snap["agents"]),1)
            self.assertNotIn("key_epoch",snap["agents"][0])
            self.assertEqual(remote_site_agent_snapshot(db,101,enrollment=self.enrollment,keys={self.agent_id:"b"*32})["agents"],[])
            self.assertEqual(remote_site_agent_snapshot(db,101,enrollment=[],keys={self.agent_id:secret})["agents"],[])
            self.assertFalse(remote_site_agent_snapshot(db,401,enrollment=self.enrollment,keys={self.agent_id:secret})["agents"][0]["connectivity_up"])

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
                    observed=110.0,
                    nonce="nonce-bad-mac",
                )
            self.assertEqual(remote_site_agent_snapshot(db, 110)["agents"], [])

    def test_missing_secret_rejects(self):
        events = [{"kind": "observation", "payload": {}}]
        mac = _mac(self.secret, self.agent_id, events, True, observed=120.0, nonce="nonce-secret")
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
                    observed=120.0,
                    nonce="nonce-secret",
                )

    def test_replayed_nonce_rejects(self):
        events = [{"kind": "observation", "payload": {"ok": True}}]
        observed, nonce = 140.0, "nonce-replay-01"
        mac = _mac(self.secret, self.agent_id, events, True, observed=observed, nonce=nonce)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            ingest_signed_observations(
                db, self.enrollment, self.agent_id, events, True,
                secret=self.secret, mac=mac, now=140, observed=observed, nonce=nonce,
            )
            with self.assertRaises(ValueError):
                ingest_signed_observations(
                    db, self.enrollment, self.agent_id, events, True,
                    secret=self.secret, mac=mac, now=141, observed=observed, nonce=nonce,
                )

    def test_stale_observed_rejects(self):
        events = [{"kind": "observation", "payload": {}}]
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            with self.assertRaises(ValueError):
                ingest_signed_observations(
                    db, self.enrollment, self.agent_id, events, True,
                    secret=self.secret, mac="ab" * 32, now=200, observed=10.0, nonce="nonce-stale",
                )

    def test_write_kind_still_rejected(self):
        events = [
            {"kind": "observation", "payload": {"ok": True}},
            {"kind": "infrastructure_write", "payload": {"cmd": "set"}},
        ]
        observed, nonce = 130.0, "nonce-write-01"
        mac = _mac(self.secret, self.agent_id, events, False, observed=observed, nonce=nonce)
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
                observed=observed,
                nonce=nonce,
            )
            self.assertEqual(len(result["buffered"]), 1)
            self.assertEqual(len(result["rejected_writes"]), 1)
            self.assertEqual(result["rejected_writes"][0]["kind"], "infrastructure_write")
            self.assertFalse(result["automatic_write_replay"])
            snap = remote_site_agent_snapshot(db, 130)
            self.assertFalse(snap["automatic_write_replay"])
            self.assertEqual(len(snap["agents"][0]["rejected_writes"]), 1)

    def test_reconnect_does_not_promote_historical_events(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            events=[{"kind":"health","payload":{"ok":True},"observed":100,"held_during_outage":True},
                    {"kind":"health","payload":{"ok":True},"observed":499,"held_during_outage":False},
                    {"kind":"health","payload":{"ok":True}}]
            result=ingest_signed_observations(db,self.enrollment,self.agent_id,events,True,
                secret=self.secret,mac=_mac(self.secret,self.agent_id,events,True,observed=500,nonce="reconnect-001"),
                now=500,observed=500,nonce="reconnect-001")
            self.assertTrue(result["applied"])
            self.assertEqual([x["live_evidence"] for x in result["buffered"]],[False,True,False])
            self.assertEqual([x["live_evidence"] for x in remote_site_agent_snapshot(db,800)["agents"][0]["buffered"]],[False,False,False])

    def test_out_of_order_batch_reports_not_applied(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            for stamp,up,nonce in [(100,False,"offline-001"),(99,True,"offline-002")]:
                result=ingest_signed_observations(db,self.enrollment,self.agent_id,[],up,
                    secret=self.secret,mac=_mac(self.secret,self.agent_id,[],up,observed=stamp,nonce=nonce),
                    now=100,observed=stamp,nonce=nonce)
            self.assertFalse(result["applied"])
            self.assertEqual(result["status"],"superseded")
            self.assertFalse(remote_site_agent_snapshot(db,100)["agents"][0]["connectivity_up"])


if __name__ == "__main__":
    unittest.main()
