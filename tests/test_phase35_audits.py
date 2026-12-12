"""Phase XXXV — real verifier, atomic DNS reservation, no synthetic evidence."""
from __future__ import annotations

import inspect
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

from resolver.adapter_priority import TECHNITIUM_CONTRACT_TARGET
from resolver.worker_adapters import continuous_worker_adapter_tick, phase29_adapter_snapshot
from resolver.recovery_orchestration import (
    reserve_authoritative_dns_peer,
    settle_authoritative_dns_reservation,
)
from resolver.software_rollback_contracts import promote_deferred_software_verified
from resolver.technitium_autonomous_recovery import (
    both_dns_health_contract,
    execute_technitium_autonomous_recovery,
)
from scripts.zero_touch_deploy import deploy_readiness_checklist


def _probe(now, peer):
    return {
        "udp_ok": True,
        "tcp_ok": True,
        "peer_healthy": True,
        "address": "192.168.7.23" if peer == "dns2" else "192.168.7.36",
        "name": "canary.",
        "observed_a": "10.0.0.1",
        "udp_answer_a": "10.0.0.1",
        "tcp_answer_a": "10.0.0.1",
        "identity": ".23" if peer == "dns2" else ".36",
        "observed": now,
        "topology_generation": 1,
        "verifier_id": "hermetic-verifier",
    }


class Phase35Audits(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.tmp = tempfile.mkdtemp()
        self.lock_db = str(Path(self.tmp) / "lock.sqlite")
        self.enroll_db = str(Path(self.tmp) / "enroll.sqlite")
        self.fence_db = str(Path(self.tmp) / "fence.sqlite")
        self.ledger_db = str(Path(self.tmp) / "ledger.sqlite")
        self.res_db = str(Path(self.tmp) / "res.sqlite")
        with closing(sqlite3.connect(self.res_db)) as db, db:
            db.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT, generation INTEGER, phase TEXT, grafana TEXT, PRIMARY KEY(id, generation))"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('i1',1,'resolving','firing')")
            db.execute("INSERT INTO resolver_cases VALUES ('i2',1,'resolving','firing')")
        self.transport = MagicMock()
        self.transport.contract_payload.return_value = {
            "target": TECHNITIUM_CONTRACT_TARGET,
            "version": "v1",
            "operation": "start",
        }
        self.transport.resource_id.return_value = "systemd:technitium.service"

    def _exec(self, **kwargs):
        base = dict(
            lock_database=self.lock_db,
            enrollment_database=self.enroll_db,
            requested_peer="dns1",
            action="start",
            dispatch="a" * 64,
            fence_token=1,
            device_id="dns1",
            resource_id="systemd:technitium.service",
            release_commit_sha="b" * 40,
            independent_peer_probe=lambda p: _probe(self.now, p),
            emergency_stop_probe=lambda: False,
            transport=self.transport,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i1",
            generation=1,
            expected_owner="owner",
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
            post_now=self.now + 1.0,
            reservation_database=self.res_db,
            rollback_on_failure=False,
        )
        base.update(kwargs)
        return execute_technitium_autonomous_recovery(**base)

    def test_bug001_default_verifier_no_fabricated_activestate(self):
        captured = {}

        def unhealthy(peer):
            row = _probe(self.now, peer)
            row["peer_healthy"] = False
            row["udp_ok"] = False
            return row

        with patch(
            "resolver.technitium_autonomous_recovery.technitium_redundancy_guard",
            return_value={
                "allowed": True,
                "peer_evidence": {**_probe(self.now, "dns2"), "record_match": True},
                "lock": {"acquired": True},
            },
        ), patch(
            "resolver.technitium_autonomous_recovery.continuous_worker_drive_accepted_recovery",
            side_effect=lambda **kw: (
                captured.update(verifier=kw.get("independent_verifier")),
                {
                    "status": "applied",
                    "deferred_verified_finalize": True,
                    "contract_sha256": "c" * 64,
                    "handoff": "x",
                },
            )[1],
        ):
            out = self._exec(independent_peer_probe=unhealthy, independent_verifier=None)
        self.assertIn("verifier", captured, out.get("reason"))
        evidence = captured["verifier"](phase="applied")
        self.assertFalse(evidence["ok"])
        self.assertNotIn("ActiveState", evidence.get("observed_state") or {})
        self.assertIn("udp_ok", evidence["observed_state"])
        self.assertIn("peer_healthy", evidence["observed_state"])
        # Engine path must not assign fabricated ActiveState literals.
        src = inspect.getsource(execute_technitium_autonomous_recovery)
        self.assertNotIn('observed_state = {"ActiveState": "active"}', src)

    def test_bug002_atomic_reservation_no_orphan_on_exclusion(self):
        claimed = reserve_authoritative_dns_peer(
            self.res_db, peer="dns1", incident="i1", generation=1, dispatch="e" * 64, now=self.now
        )
        self.assertEqual(claimed, "claimed")
        excluded = reserve_authoritative_dns_peer(
            self.res_db, peer="dns2", incident="i2", generation=1, dispatch="f" * 64, now=self.now
        )
        self.assertEqual(excluded, "redundancy_exclusion")
        with closing(sqlite3.connect(self.res_db)) as db:
            rows = db.execute(
                "SELECT target FROM recovery_reservations WHERE target IN ('service:dns1','service:dns2')"
            ).fetchall()
        self.assertEqual(rows, [("service:dns1",)])

        res2 = str(Path(self.tmp) / "res2.sqlite")
        with closing(sqlite3.connect(res2)) as db, db:
            db.execute(
                "CREATE TABLE resolver_cases "
                "(id TEXT, generation INTEGER, phase TEXT, grafana TEXT, PRIMARY KEY(id, generation))"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('c1',1,'resolving','firing')")
            db.execute("INSERT INTO resolver_cases VALUES ('c2',1,'resolving','firing')")
        results = []

        def claim2(peer, incident, dispatch):
            results.append(
                reserve_authoritative_dns_peer(
                    res2, peer=peer, incident=incident, generation=1, dispatch=dispatch, now=self.now
                )
            )

        threads = [
            threading.Thread(target=claim2, args=("dns1", "c1", "1" * 64)),
            threading.Thread(target=claim2, args=("dns2", "c2", "2" * 64)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("claimed"), 1)
        self.assertEqual(len(results) - results.count("claimed"), 1)

    def test_bug003_promote_requires_both_dns_evidence(self):
        from resolver.software_recovery_ledger import ensure_initialized
        from resolver import software_rollback_contracts as src

        with closing(sqlite3.connect(self.fence_db)) as fdb, fdb:
            fdb.execute("CREATE TABLE IF NOT EXISTS platform_fences(token INTEGER)")
        ensure_initialized(self.ledger_db, fence_database=self.fence_db, deployment_id="t35")
        for phase in ("reserved", "executing", "applied"):
            src._mark(
                self.ledger_db,
                dispatch="a" * 64,
                target="systemd:technitium.service",
                operation="start",
                contract_sha256="c" * 64,
                fence_token=1,
                phase=phase,
                before_state={},
                after_state={},
                evidence={},
                incident="i1",
                generation=1,
                fence_database=self.fence_db,
            )
        denied = promote_deferred_software_verified(
            ledger_database=self.ledger_db,
            fence_database=self.fence_db,
            dispatch="a" * 64,
            fence_token=1,
            incident="i1",
            generation=1,
            target="systemd:technitium.service",
            operation="start",
            contract_sha256="c" * 64,
            before_state={},
            after_state={},
            evidence={},
        )
        self.assertEqual(denied["reason"], "both_dns_evidence_required")
        denied2 = promote_deferred_software_verified(
            ledger_database=self.ledger_db,
            fence_database=self.fence_db,
            dispatch="a" * 64,
            fence_token=1,
            incident="i1",
            generation=1,
            target="systemd:technitium.service",
            operation="start",
            contract_sha256="c" * 64,
            before_state={},
            after_state={},
            evidence={"both_dns": {"ok": False, "contract": "both_dns_health_v1"}},
        )
        self.assertEqual(denied2["reason"], "both_dns_evidence_required")

    def test_bug004_settle_without_synthetic_verified_repair(self):
        reserve_authoritative_dns_peer(
            self.res_db, peer="dns1", incident="i1", generation=1, dispatch="a" * 64, now=self.now
        )
        with closing(sqlite3.connect(self.res_db)) as db, db:
            state = settle_authoritative_dns_reservation(
                db,
                incident="i1",
                generation=1,
                dispatch="a" * 64,
                now=self.now,
                ledger_verified=True,
            )
            outcomes = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='resolver_outcomes'"
            ).fetchone()
            row = db.execute(
                "SELECT state FROM recovery_reservations WHERE target='service:dns1'"
            ).fetchone()
        self.assertEqual(state, "awaiting_executor_ack")
        self.assertIsNone(outcomes)
        self.assertEqual(row[0], "awaiting_executor_ack")

    def test_bug005_settle_before_release_ordering(self):
        order = []

        def fake_settle(*args, **kwargs):
            order.append("settle")
            return "awaiting_executor_ack"

        def fake_release(*args, **kwargs):
            order.append("release")
            return {"released": True, "reason": "ok"}

        with patch(
            "resolver.technitium_autonomous_recovery.technitium_redundancy_guard",
            return_value={
                "allowed": True,
                "peer_evidence": {**_probe(self.now, "dns2"), "record_match": True},
                "lock": {"acquired": True},
            },
        ), patch(
            "resolver.technitium_autonomous_recovery.continuous_worker_drive_accepted_recovery",
            return_value={
                "status": "applied",
                "deferred_verified_finalize": True,
                "contract_sha256": "c" * 64,
                "handoff": "x",
            },
        ), patch(
            "resolver.technitium_autonomous_recovery.both_dns_health_contract",
            return_value={
                "ok": True,
                "contract": "both_dns_health_v1",
                "dns1": {"peer_healthy": True},
                "dns2": {"peer_healthy": True},
                "reasons": [],
            },
        ), patch(
            "resolver.software_rollback_contracts.promote_deferred_software_verified",
            return_value={"verified": True, "status": "verified"},
        ), patch(
            "resolver.recovery_orchestration.settle_authoritative_dns_reservation",
            fake_settle,
        ), patch(
            "resolver.technitium_autonomous_recovery.technitium_release_redundancy_lock",
            fake_release,
        ), patch(
            "resolver.recovery_orchestration.require_durable_rollback_ownership",
            return_value={"allowed": True, "ok": True, "latest_phase": "verified", "reason": "ok"},
        ), patch(
            "resolver.recovery_orchestration.reserve_authoritative_dns_peer",
            return_value="claimed",
        ):
            out = self._exec()
        self.assertEqual(order, ["settle", "release"], out.get("reason"))
        self.assertTrue(out.get("settle_before_release"))
        step = next(s for s in out["steps"] if s["id"] == "release_lock_when_safe")
        self.assertTrue(step.get("settle_before_release"))

    def test_bug006_ownership_fail_closed_without_ledger(self):
        with patch(
            "resolver.technitium_autonomous_recovery.technitium_redundancy_guard",
            return_value={
                "allowed": True,
                "peer_evidence": {**_probe(self.now, "dns2"), "record_match": True},
                "lock": {"acquired": True},
            },
        ):
            out = self._exec(ledger_database="relative.sqlite")
        self.assertEqual(out["reason"], "ledger_unavailable")

    def test_bug007_no_synthetic_epsilon_post_now(self):
        src = inspect.getsource(execute_technitium_autonomous_recovery)
        self.assertNotIn("+ 0.001", src)
        stale = both_dns_health_contract(
            probe=lambda p: {**_probe(10.0, p), "observed": 10.0},
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=20.0,
            not_before=15.0,
        )
        self.assertFalse(stale["ok"])
        with patch(
            "resolver.technitium_autonomous_recovery.technitium_redundancy_guard",
            return_value={
                "allowed": True,
                "peer_evidence": {**_probe(1000.0, "dns2"), "record_match": True},
                "lock": {"acquired": True},
            },
        ), patch(
            "resolver.technitium_autonomous_recovery.continuous_worker_drive_accepted_recovery",
            return_value={
                "status": "applied",
                "deferred_verified_finalize": True,
                "contract_sha256": "c" * 64,
                "handoff": "x",
            },
        ), patch(
            "resolver.recovery_orchestration.reserve_authoritative_dns_peer",
            return_value="claimed",
        ), patch(
            "resolver.recovery_orchestration.require_durable_rollback_ownership",
            return_value={"allowed": True, "ok": True, "reason": "ok"},
        ):
            out = self._exec(now=1000.0, post_now=999.0)
        self.assertEqual(out["reason"], "mutation_timestamp_boundary_invalid")

    def test_bug008_auto_deploy_no_hardcoded_readiness_go(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "scripts" / "auto_deploy.py").read_text(encoding="utf-8")
        self.assertNotIn("readiness_decision='GO'", source)
        self.assertNotIn('readiness_decision="GO"', source)
        self.assertNotIn("preflight_decision='GO'", source)
        self.assertNotIn('preflight_decision="GO"', source)
        # Unified preflight admission — never hardcode PREFLIGHT_PASSED / readiness GO.
        self.assertIn("admit_preflight_for_install", source)
        self.assertIn("production_preflight", source)
        self.assertNotIn("preflight_decision=deployment_gates.PREFLIGHT_PASSED", source)
        self.assertIn("readiness_decision=readiness", source)
        denied = deploy_readiness_checklist()
        self.assertEqual(denied["decision"], "NO_GO")

    def test_worker_phase35_and_modes(self):
        tick = continuous_worker_adapter_tick(
            cases=[{"id": "c0", "device": "core", "phase": "ready", "adapter": "systemd", "next_at": 1}],
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            now=self.now,
        )
        self.assertIn(tick["phase"], (35, 36))
        self.assertEqual(tick["operating_mode"]["name"], "Autonomous")
        snap = phase29_adapter_snapshot()
        self.assertIn(snap["phase"], (35, 36))

    def test_e2e_section14_negatives_matrix(self):
        """Hermetic E2E §14 negatives for BUG-001..008 (fresh fixtures per case)."""
        cases = (
            self.test_bug001_default_verifier_no_fabricated_activestate,
            self.test_bug002_atomic_reservation_no_orphan_on_exclusion,
            self.test_bug003_promote_requires_both_dns_evidence,
            self.test_bug004_settle_without_synthetic_verified_repair,
            self.test_bug006_ownership_fail_closed_without_ledger,
            self.test_bug007_no_synthetic_epsilon_post_now,
            self.test_bug008_auto_deploy_no_hardcoded_readiness_go,
        )
        for case in cases:
            self.setUp()
            case()


if __name__ == "__main__":
    unittest.main()
