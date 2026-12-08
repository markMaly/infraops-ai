import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.dns_configuration_review import FIELDS, field_digest
from resolver.dns_operator_release import operator_release_dns_quarantine
from resolver.dns_peer_protection import quarantine, reserve
from resolver.dns_recovery_acceptance import assess
from resolver.dns_service_recovery_candidate import execute
from resolver.executor_guard import distributed_coordination_quarantine


class DnsOperatorReleaseTests(unittest.TestCase):
    def verified_db(self, role="dns1"):
        root = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(root.cleanup)
        path = Path(root.name) / "dns.db"
        rows = [
            dict(role=r, device=r, address=a, name="internal.example.test", expected_a="192.168.7.99")
            for r, a in (("dns1", "192.168.7.36"), ("dns2", "192.168.7.23"))
        ]
        baseline = {
            r["role"]: dict(device=r["device"], address=r["address"], digests={k: field_digest(k) for k in FIELDS})
            for r in rows
        }
        tick = [100]
        actions = []
        dispatch = "a" * 64

        def snapshot(stamp, after=False, canary=None):
            out = {"plain": {}, "encrypted": {}, "services": {}}
            for r in rows:
                name = r["role"]
                ident = dict(device=name, address=r["address"])
                healthy = after or name != role
                out["plain"][name] = dict(
                    ident,
                    dns_transports={"udp": healthy, "tcp": healthy},
                    transport_source_times={"udp": stamp, "tcp": stamp},
                )
                out["services"][name] = dict(
                    ident, process="running" if healthy else "stopped", observed=stamp
                )
                out["encrypted"][name] = dict(
                    ident,
                    protocols={
                        p: dict(status="healthy", healthy=True, observed=stamp) for p in ("doh", "dot")
                    }
                    if healthy
                    else {},
                )
            if canary is not None:
                out["canary"] = canary
            return out

        def observe():
            return snapshot(tick[0] - 1, bool(actions))

        def start(target, key):
            actions.append(key)
            tick[0] = 110
            return True

        def collect(targets, started):
            samples = []
            external = copy.deepcopy(rows)
            for r in external:
                r.update(name="external.example.test", expected_a="203.0.113.1")
            for t in (115, 125, 135):
                config = copy.deepcopy(baseline)
                for c in config.values():
                    c["observed"] = t - 1
                samples.append(
                    dict(
                        observed=t,
                        configuration=config,
                        internal=snapshot(t - 1, True, copy.deepcopy(rows)),
                        external=snapshot(t - 1, True, copy.deepcopy(external)),
                    )
                )
            tick[0] = 136
            return samples

        self.assertEqual(
            execute(
                path,
                role,
                dispatch,
                rows,
                observe=observe,
                admit=lambda *_: True,
                start=start,
                clock=lambda: tick[0],
                baseline=baseline,
                collect_verification=collect,
            ),
            "verified_reserved",
        )
        return path, role, dispatch

    def test_authorized_release_clears_quarantine_preserves_history(self):
        path, role, dispatch = self.verified_db()
        with sqlite3.connect(path) as db:
            self.assertTrue(quarantine(db))
            self.assertTrue(distributed_coordination_quarantine(db))
            before = {
                "attempts": db.execute("SELECT COUNT(*) FROM dns_recovery_attempts").fetchone()[0],
                "fences": db.execute("SELECT COUNT(*) FROM dns_recovery_fences").fetchone()[0],
                "verification": db.execute("SELECT COUNT(*) FROM dns_recovery_verification").fetchone()[0],
            }
            report = assess(db, role, dispatch)
            self.assertTrue(report["release_candidate"])
            self.assertFalse(report["release_authorized"])
        self.assertEqual(
            operator_release_dns_quarantine(
                path,
                role,
                dispatch,
                "admin",
                "INFRA-DNS-1",
                "verified_consistent_unauthenticated",
                lambda: True,
                lambda: True,
            ),
            "operator_released",
        )
        with sqlite3.connect(path) as db:
            self.assertFalse(quarantine(db))
            self.assertFalse(distributed_coordination_quarantine(db))
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM dns_recovery_attempts").fetchone()[0],
                before["attempts"],
            )
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM dns_recovery_fences").fetchone()[0],
                before["fences"],
            )
            self.assertEqual(
                db.execute("SELECT COUNT(*) FROM dns_recovery_verification").fetchone()[0],
                before["verification"],
            )
            self.assertIsNone(db.execute("SELECT 1 FROM dns_recovery_reservation").fetchone())
            row = db.execute(
                "SELECT role,fencing_token,release_reason,release_authority,evidence_ref FROM dns_operator_release"
            ).fetchone()
            self.assertEqual(row[0], role)
            self.assertGreater(row[1], 0)
            self.assertEqual(row[2:], ("verified_consistent_unauthenticated", "admin", "INFRA-DNS-1"))
            released = assess(db, role, dispatch)
            self.assertTrue(released["release_authorized"])
            self.assertEqual(released["decision"], "OPERATOR_RELEASED")
        # Same dispatch cannot be reserved again; a fresh peer dispatch may proceed.
        self.assertFalse(
            reserve(
                path,
                role,
                dispatch,
                [
                    dict(role=r, device=r, address=a, name="canary.example.test", expected_a="192.168.7.99")
                    for r, a in (("dns1", "192.168.7.36"), ("dns2", "192.168.7.23"))
                ],
                {},
                {},
                {},
                now=200,
            )
        )

    def test_orphaned_and_ambiguous_remain_blocked(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            path = Path(root) / "dns.db"
            with sqlite3.connect(path) as db:
                db.execute(
                    "CREATE TABLE dns_recovery_attempts(dispatch TEXT PRIMARY KEY,role TEXT,started REAL,state TEXT)"
                )
                db.execute(
                    "INSERT INTO dns_recovery_attempts VALUES (?,?,90,'uncertain')",
                    ("a" * 64, "dns1"),
                )
                self.assertTrue(quarantine(db))
            self.assertEqual(
                operator_release_dns_quarantine(
                    path,
                    "dns1",
                    "a" * 64,
                    "admin",
                    "INFRA-DNS-2",
                    "verified_consistent_unauthenticated",
                    lambda: True,
                    lambda: True,
                ),
                "not_releasable",
            )
            with sqlite3.connect(path) as db:
                self.assertTrue(quarantine(db))
                self.assertIsNone(db.execute("SELECT 1 FROM dns_operator_release").fetchone())

    def test_stop_or_busy_writers_block_release(self):
        path, role, dispatch = self.verified_db("dns2")
        self.assertEqual(
            operator_release_dns_quarantine(
                path,
                role,
                dispatch,
                "admin",
                "INFRA-DNS-3",
                "verified_consistent_unauthenticated",
                lambda: False,
                lambda: True,
            ),
            "blocked",
        )
        self.assertEqual(
            operator_release_dns_quarantine(
                path,
                role,
                dispatch,
                "admin",
                "INFRA-DNS-3",
                "verified_consistent_unauthenticated",
                lambda: True,
                lambda: False,
            ),
            "blocked",
        )
        with sqlite3.connect(path) as db:
            self.assertTrue(quarantine(db))


if __name__ == "__main__":
    unittest.main()
