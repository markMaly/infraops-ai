import copy
import hashlib
import sqlite3
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from resolver.dns_configuration_review import FIELDS, field_digest
from resolver.dns_operator_release import (
    operator_release_dns_quarantine,
    release_ledger_status,
    released_dispatches,
    validate_release_record,
)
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

    def release(self, path, role, dispatch, **kwargs):
        params = dict(
            database=path,
            role=role,
            dispatch=dispatch,
            operator="admin",
            evidence="INFRA-DNS-1",
            reason="verified_consistent_unauthenticated",
            quiescent=lambda: True,
            stopped=lambda: True,
        )
        params.update(kwargs)
        return operator_release_dns_quarantine(**params)

    def release_row(self, db, dispatch=None):
        sql = """SELECT dispatch,role,fencing_token,recovery_generation,verification_evidence,
                        release_reason,release_authority,evidence_ref,released
                 FROM dns_operator_release"""
        if dispatch is None:
            return db.execute(sql).fetchone()
        return db.execute(sql + " WHERE dispatch=?", (dispatch,)).fetchone()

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
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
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
            audit = db.execute(
                "SELECT event,mode,authority FROM dns_release_audit WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            self.assertEqual(audit, ("operator_released", "lab", "admin"))
            released = assess(db, role, dispatch)
            self.assertTrue(released["release_authorized"])
            self.assertEqual(released["decision"], "OPERATOR_RELEASED")
            self.assertFalse(released["production_authorized"])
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

    def test_wrong_role_token_generation_digest_and_missing_relations(self):
        path, role, dispatch = self.verified_db()
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
        with sqlite3.connect(path) as db:
            row = list(self.release_row(db, dispatch))
            self.assertIsNotNone(validate_release_record(db, row))

            wrong_role = list(row)
            wrong_role[1] = "dns2" if role == "dns1" else "dns1"
            self.assertIsNone(validate_release_record(db, wrong_role))

            wrong_token = list(row)
            wrong_token[2] = row[2] + 99
            self.assertIsNone(validate_release_record(db, wrong_token))

            wrong_generation = list(row)
            wrong_generation[3] = float(row[3]) + 50
            self.assertIsNone(validate_release_record(db, wrong_generation))

            wrong_digest = list(row)
            wrong_digest[4] = "b" * 64
            self.assertIsNone(validate_release_record(db, wrong_digest))

            db.execute("DELETE FROM dns_recovery_verification WHERE dispatch=?", (dispatch,))
            self.assertIsNone(validate_release_record(db, row))
            self.assertEqual(release_ledger_status(db)[1], True)
            self.assertTrue(quarantine(db))

    def test_missing_attempt_orphaned_and_duplicate_release(self):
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
                self.release(path, "dns1", "a" * 64, evidence="INFRA-DNS-2"),
                "not_releasable",
            )
            with sqlite3.connect(path) as db:
                self.assertTrue(quarantine(db))
                # ensure_release_schema already created an empty release table.
                self.assertIsNone(db.execute("SELECT 1 FROM dns_operator_release").fetchone())

                # Orphaned release row with no matching attempt/fence/verification.
                db.execute(
                    "INSERT INTO dns_operator_release VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "c" * 64,
                        "dns1",
                        1,
                        90.0,
                        "d" * 64,
                        "verified_consistent_unauthenticated",
                        "admin",
                        "ORPHAN",
                        200.0,
                        "lab",
                        None,
                    ),
                )
                self.assertEqual(released_dispatches(db), set())
                self.assertTrue(release_ledger_status(db)[1])
                self.assertTrue(quarantine(db))

                # Broken digest / relational mismatch remains corrupt after cleanup attempt.
                db.execute("DELETE FROM dns_operator_release")
                db.execute(
                    "INSERT INTO dns_operator_release VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        "a" * 64,
                        "dns1",
                        1,
                        90.0,
                        "d" * 64,
                        "verified_consistent_unauthenticated",
                        "admin",
                        "DUP1",
                        200.0,
                        "lab",
                        None,
                    ),
                )
                self.assertTrue(release_ledger_status(db)[1])

    def test_active_reservation_plus_release_always_blocks(self):
        path, role, dispatch = self.verified_db()
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
        with sqlite3.connect(path) as db:
            self.assertFalse(quarantine(db))
            db.execute(
                "INSERT INTO dns_recovery_reservation VALUES (1,?,?,150,'claimed')",
                (role, dispatch),
            )
            self.assertTrue(quarantine(db))
            report = assess(db, role, dispatch)
            self.assertEqual(report["evidence"], "RESERVATION_RELEASE_CONFLICT")
            self.assertFalse(report["release_authorized"])

    def test_invalid_reason_unauthorized_operator_and_production_gates(self):
        path, role, dispatch = self.verified_db()
        with self.assertRaises(ValueError):
            self.release(path, role, dispatch, reason="force_clear")
        with self.assertRaises(ValueError):
            self.release(path, role, dispatch, operator="bad operator!")
        self.assertEqual(
            self.release(
                path,
                role,
                dispatch,
                mode="production",
                reason="authenticated_operator_verified",
                live_verify=None,
            ),
            "production_verifier_unenrolled",
        )
        with patch.dict("os.environ", {"INFRAOPS_DNS_PRODUCTION_VERIFIER": "dns-verifier-1"}, clear=False):
            self.assertEqual(
                self.release(
                    path,
                    role,
                    dispatch,
                    mode="production",
                    reason="authenticated_operator_verified",
                    live_verify=lambda *_: True,
                ),
                "live_verify_failed",
            )
            with sqlite3.connect(path) as db:
                token, started = db.execute(
                    "SELECT token,started FROM dns_recovery_verification WHERE dispatch=?",
                    (dispatch,),
                ).fetchone()
                evidence_sha = assess(db, role, dispatch)["evidence_sha256"]
            now = time.time()

            def production_payload(*_):
                return {
                    "schema_version": 1,
                    "deployment_environment": "production",
                    "verifier_identity": "dns-verifier-1",
                    "authenticated_operator": "admin",
                    "role": role,
                    "dispatch": dispatch,
                    "fencing_token": token,
                    "recovery_generation": started,
                    "dns1": {"identity": "dns1", "healthy": True, "observed_at": now},
                    "dns2": {"identity": "dns2", "healthy": True, "observed_at": now},
                    "internal_dns_ok": True,
                    "external_dns_ok": True,
                    "udp_ok": True,
                    "tcp_ok": True,
                    "doh_ok": False,
                    "dot_ok": False,
                    "independent_source": "probe-a",
                    "observed_at": now,
                    "verification_evidence": evidence_sha,
                    "authentication_proof": "c" * 64,
                }

            self.assertEqual(
                self.release(
                    path,
                    role,
                    dispatch,
                    mode="production",
                    reason="authenticated_operator_verified",
                    live_verify=production_payload,
                ),
                "operator_released",
            )

    def test_concurrent_release_exactly_one_winner(self):
        path, role, dispatch = self.verified_db()
        results = []

        def worker(evidence):
            results.append(self.release(path, role, dispatch, evidence=evidence))

        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(worker, f"INFRA-DNS-C{i}") for i in (1, 2)]
            for job in jobs:
                job.result()
        self.assertEqual(results.count("operator_released"), 1)
        self.assertEqual(len(results), 2)
        self.assertTrue(any(r in ("release_conflict", "reservation_changed", "operator_released") for r in results))
        with sqlite3.connect(path) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM dns_operator_release").fetchone()[0], 1)
            self.assertIsNone(db.execute("SELECT 1 FROM dns_recovery_reservation").fetchone())
            self.assertFalse(quarantine(db))

    def test_interrupted_release_transaction_keeps_quarantine(self):
        path, role, dispatch = self.verified_db()
        with sqlite3.connect(path) as db:
            report = assess(db, role, dispatch)
            evidence_sha = report["evidence_sha256"]
            token, started, verified_at = db.execute(
                "SELECT token,started,verified_at FROM dns_recovery_verification WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            from resolver.dns_operator_release import ensure_release_schema

            ensure_release_schema(db)
            # Partial restore / interrupted commit: release row without clearing reservation.
            db.execute(
                "INSERT INTO dns_operator_release VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    dispatch,
                    role,
                    token,
                    float(started),
                    evidence_sha,
                    "verified_consistent_unauthenticated",
                    "admin",
                    "PARTIAL",
                    float(verified_at) + 1,
                    "lab",
                    None,
                ),
            )
            self.assertTrue(quarantine(db))
            self.assertEqual(assess(db, role, dispatch)["evidence"], "RESERVATION_RELEASE_CONFLICT")
        self.assertEqual(
            self.release(path, role, dispatch, evidence="PARTIAL"),
            "reservation_release_conflict",
        )
        with sqlite3.connect(path) as db:
            self.assertTrue(quarantine(db))
            self.assertIsNotNone(db.execute("SELECT 1 FROM dns_recovery_reservation").fetchone())

    def test_replay_after_valid_release_is_idempotent(self):
        path, role, dispatch = self.verified_db()
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
        self.assertEqual(
            self.release(path, role, dispatch, evidence="INFRA-DNS-OTHER"),
            "release_conflict",
        )

    def test_later_unrelated_fence_does_not_invalidate_prior_release(self):
        path, role, dispatch = self.verified_db()
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
        with sqlite3.connect(path) as db:
            row = self.release_row(db, dispatch)
            token = row[2]
            db.execute(
                "INSERT INTO dns_recovery_fences VALUES (?,?,?,?)",
                (token + 1, "b" * 64, "dns2", 500.0),
            )
            # Prior release remains relationally valid even though MAX(token) advanced.
            self.assertIsNotNone(validate_release_record(db, row, require_max_token=False))
            self.assertIsNone(validate_release_record(db, row, require_max_token=True))
            valid, corrupt = release_ledger_status(db)
            self.assertFalse(corrupt)
            self.assertEqual(valid, {dispatch})
            # Unrelated unresolved fence history still quarantines new writes.
            self.assertTrue(quarantine(db))
            released = assess(db, role, dispatch)
            self.assertTrue(released["release_authorized"])
            self.assertEqual(released["decision"], "OPERATOR_RELEASED")

    def test_subsequent_legitimate_recovery_with_new_dispatch(self):
        path, role, dispatch = self.verified_db()
        self.assertEqual(self.release(path, role, dispatch), "operator_released")
        peer = "dns2" if role == "dns1" else "dns1"
        rows = [
            dict(role=r, device=r, address=a, name="canary.example.test", expected_a="192.168.7.99")
            for r, a in (("dns1", "192.168.7.36"), ("dns2", "192.168.7.23"))
        ]
        plain = {}
        services = {}
        for r in rows:
            name = r["role"]
            ident = dict(device=name, address=r["address"])
            healthy = name != peer
            plain[name] = dict(
                ident,
                dns_transports={"udp": healthy, "tcp": healthy},
                transport_source_times={"udp": 250, "tcp": 250},
            )
            services[name] = dict(ident, process="running" if healthy else "stopped", observed=250)
        # New dispatch may claim after authorized release of prior history.
        self.assertTrue(reserve(path, peer, "b" * 64, rows, plain, {}, services, now=260))
        with sqlite3.connect(path) as db:
            self.assertTrue(quarantine(db))

    def test_stop_or_busy_writers_block_release(self):
        path, role, dispatch = self.verified_db("dns2")
        self.assertEqual(
            self.release(path, role, dispatch, quiescent=lambda: False, evidence="INFRA-DNS-3"),
            "blocked",
        )
        self.assertEqual(
            self.release(path, role, dispatch, stopped=lambda: False, evidence="INFRA-DNS-3"),
            "blocked",
        )
        with sqlite3.connect(path) as db:
            self.assertTrue(quarantine(db))

    def test_string_length_is_not_evidence_integrity(self):
        path, role, dispatch = self.verified_db()
        with sqlite3.connect(path) as db:
            raw = db.execute(
                "SELECT evidence FROM dns_recovery_verification WHERE dispatch=?",
                (dispatch,),
            ).fetchone()[0]
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            # Mutate persisted bytes while keeping digest length identical.
            db.execute(
                "UPDATE dns_recovery_verification SET evidence=? WHERE dispatch=?",
                (raw[:-1] + ("X" if raw[-1] != "X" else "Y"), dispatch),
            )
            report = assess(db, role, dispatch)
            self.assertFalse(report.get("release_candidate"))
            self.assertNotEqual(
                hashlib.sha256(
                    db.execute(
                        "SELECT evidence FROM dns_recovery_verification WHERE dispatch=?",
                        (dispatch,),
                    ).fetchone()[0].encode("utf-8")
                ).hexdigest(),
                digest,
            )
        self.assertEqual(self.release(path, role, dispatch), "not_releasable")


if __name__ == "__main__":
    unittest.main()
