"""Characterization of JARVIS 3.1 starting behavior before adaptive-recovery wiring.

These tests document the pre-change runtime contracts. Later adaptive-recovery
tests assert the new fail-closed behavior when the feature is enforced.
"""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.learning_quality import failed_attempt_blocks, failed_attempt_record
from resolver.recovery_strategy import recovery_strategy, recovery_strategy_with_negatives


class Jarvis31CharacterizationTests(unittest.TestCase):
    def test_enforced_strategy_never_reuses_history_without_negative_lookup(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_select_strategy

        for lookup in (None, lambda *args: {"eligible_fast_path": False}):
            selected = adaptive_runtime_select_strategy(
                "db", {"fingerprint": "fp"}, {"kind": "docker", "device": "plex"},
                lambda *args: self.fail("duplicate plain strategy lookup"),
                mode_fn=lambda site: "ENFORCED",
                identity_fn=lambda *args: {"site": "a", "action_id": "start",
                                           "target_hash": "t", "enrollment_digest": "e"},
                negatives_fn=lookup,
            )
            self.assertFalse(selected["strategy"]["eligible_fast_path"])
            if lookup is None:
                self.assertTrue(selected["strategy"]["failed_attempt_unknown"])

    def test_enforced_decision_cannot_fall_back_to_legacy_fast_path(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_diagnosis_gate

        for response in (None, {}, {"mode": "DISABLED"}, {"mode": "ENFORCED", "allow_fast_path": True}):
            with self.subTest(response=response):
                gate = adaptive_runtime_diagnosis_gate(
                    "db", {}, {}, {}, [], {"eligible_fast_path": True}, None, "ENFORCED",
                    apply_fn=lambda *args: response, fast_path_fn=lambda *args: True,
                )
                self.assertTrue(gate["blocked"])
                self.assertFalse(gate["allow_fast"])

    def test_disabled_mode_keeps_the_plain_recovery_strategy(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_select_strategy

        calls = []

        def strategy(database, fingerprint, kind, device):
            calls.append(("plain", fingerprint, kind, device))
            return {"eligible_fast_path": False, "verified": 0}

        def negatives(*args):
            calls.append(("negatives",))
            return {"eligible_fast_path": True}

        selected = adaptive_runtime_select_strategy(
            "unused.db",
            {"fingerprint": "fp"},
            {"kind": "ubuntu", "device": "dns1"},
            strategy,
            mode_fn=lambda site: "DISABLED",
            identity_fn=lambda case, target: {"site": "malachov", "action_id": "start", "target_hash": "t", "enrollment_digest": "e"},
            negatives_fn=negatives,
        )
        self.assertEqual(selected["mode"], "DISABLED")
        self.assertFalse(selected["strategy"]["eligible_fast_path"])
        self.assertEqual(calls, [("plain", "fp", "ubuntu", "dns1")])

    def test_enforced_mode_uses_negative_memory_and_failed_lookup_blocks_fast_path(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_select_strategy

        def strategy(database, fingerprint, kind, device):
            return {"eligible_fast_path": True, "verified": 2}

        def negatives(database, fingerprint, kind, device, action, target_hash, enrollment):
            self.assertEqual((action, target_hash, enrollment), ("linux_service_start", "target", "enroll"))
            return {"eligible_fast_path": False, "failed_attempt_blocked": True}

        selected = adaptive_runtime_select_strategy(
            "unused.db",
            {"fingerprint": "fp"},
            {"kind": "ubuntu", "device": "dns1"},
            strategy,
            mode_fn=lambda site: "ENFORCED",
            identity_fn=lambda case, target: {
                "site": "malachov",
                "action_id": "linux_service_start",
                "target_hash": "target",
                "enrollment_digest": "enroll",
            },
            negatives_fn=negatives,
        )
        self.assertEqual(selected["mode"], "ENFORCED")
        self.assertTrue(selected["strategy"]["failed_attempt_blocked"])
        self.assertFalse(selected["strategy"]["eligible_fast_path"])

        def broken(*args):
            raise sqlite3.Error("negative memory unavailable")

        failed = adaptive_runtime_select_strategy(
            "unused.db",
            {"fingerprint": "fp"},
            {"kind": "ubuntu", "device": "dns1"},
            strategy,
            mode_fn=lambda site: "ENFORCED",
            identity_fn=lambda case, target: {
                "site": "malachov",
                "action_id": "linux_service_start",
                "target_hash": "target",
                "enrollment_digest": "enroll",
            },
            negatives_fn=broken,
        )
        self.assertFalse(failed["strategy"]["eligible_fast_path"])
        self.assertTrue(failed["strategy"]["failed_attempt_unknown"])

    def test_missing_failed_attempt_table_is_unblocked(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            db = str(Path(folder) / "empty.db")
            sqlite3.connect(db).close()
            digest = hashlib.sha256(b"target").hexdigest()
            self.assertFalse(failed_attempt_blocks(db, "fp", "service_start", digest, digest, 1000))

    def test_live_classified_runbook_does_not_enable_legacy_fast_path(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            db = Path(folder) / "db"
            now = 100000
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
                conn.execute("CREATE TABLE resolver_memory(id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
                for generation in (1, 2):
                    conn.execute(
                        "INSERT INTO resolver_outcomes VALUES ('inc',?,'fp','verified_repair',1,'op',?)",
                        (generation, now - 100 + generation),
                    )
                    proof = {
                        "runbook": "linux_service_start",
                        "device": "dns1",
                        "kind": "ubuntu",
                        "operation": "op",
                        "independent_health": True,
                        "sample_time": 99900,
                    }
                    conn.execute(
                        "INSERT INTO resolver_memory VALUES (?,'fp','linux_service_start',?)",
                        ("inc:" + str(generation), json.dumps(proof)),
                    )
            decision = recovery_strategy(str(db), "fp", "ubuntu", "dns1", now)
            self.assertFalse(decision["eligible_fast_path"])
            self.assertEqual(decision["verified"], 0)

    def test_with_negatives_fail_open_when_checker_errors(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            db = Path(folder) / "db"
            now = 100000
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
                conn.execute("CREATE TABLE resolver_memory(id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
                for generation in (1, 2):
                    conn.execute(
                        "INSERT INTO resolver_outcomes VALUES ('inc',?,'fp','verified_repair',1,'op',?)",
                        (generation, now - 100 + generation),
                    )
                    proof = {
                        "runbook": "service_start",
                        "device": "dns1",
                        "kind": "technitium",
                        "operation": "op",
                        "independent_health": True,
                    }
                    conn.execute(
                        "INSERT INTO resolver_memory VALUES (?,'fp','service_start',?)",
                        ("inc:" + str(generation), json.dumps(proof)),
                    )
            target = hashlib.sha256(b"dns1").hexdigest()
            enroll = hashlib.sha256(b"enroll").hexdigest()
            failed_attempt_record(str(db), "fp", "op", target, enroll, "escalated", now - 10)
            blocked = recovery_strategy_with_negatives(str(db), "fp", "technitium", "dns1", "op", target, enroll, now)
            self.assertTrue(blocked["failed_attempt_blocked"])
            self.assertFalse(blocked["eligible_fast_path"])

    def test_enforced_diagnosis_gate_blocks_dispatch_when_decision_holds(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_diagnosis_gate

        gate = adaptive_runtime_diagnosis_gate(
            "unused.db",
            {"id": "inc", "generation": 1},
            {"kind": "ubuntu", "device": "dns1"},
            {"emergency_stop": False, "auto_mode": "full"},
            [],
            {"eligible_fast_path": True},
            {"allow_fast_path": True},
            "ENFORCED",
            apply_fn=lambda *args: {
                "mode": "ENFORCED",
                "block_dispatch": True,
                "allow_fast_path": False,
                "decision": {"decision": "INVESTIGATE_UPSTREAM"},
            },
            hold_fn=lambda *args: {"explanation_sk": "held"},
            fast_path_fn=lambda *args: True,
        )
        self.assertTrue(gate["blocked"])
        self.assertFalse(gate["allow_fast"])
        self.assertEqual(gate["hold"]["explanation_sk"], "held")

    def test_asset_without_confirmed_parents_is_not_held_as_unknown(self):
        import os
        import time
        from resolver.application.use_cases.adaptive_recovery import adaptive_dependency_reevaluation, adaptive_pre_dispatch_guard
        from resolver.dependency_intelligence import dependency_correct, dependency_graph_load, dependency_graph_persist, dependency_health_project
        from resolver.adaptive_recovery import adaptive_recovery_migrate

        previous = os.environ.get("INFRAOPS_ADAPTIVE_RECOVERY_MODE")
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        self.addCleanup(lambda: os.environ.__setitem__("INFRAOPS_ADAPTIVE_RECOVERY_MODE", previous) if previous is not None else os.environ.pop("INFRAOPS_ADAPTIVE_RECOVERY_MODE", None))

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "graph.db")
            now = time.time()
            adaptive_recovery_migrate(db, now)
            dependency_graph_persist(db, {
                "nodes": [
                    {"id": "app", "node_type": "APPLICATION", "site": "malachov", "label": "app"},
                    {"id": "db", "node_type": "DATABASE", "site": "malachov", "label": "db"},
                ],
                "edges": [],
            }, now)
            case = {"id": "solo", "generation": 1, "fingerprint": "fp-solo", "event": json.dumps({"labels": {"site": "malachov"}})}
            target = {"kind": "ubuntu", "device": "app", "unit": "app.service"}
            reevaluation = adaptive_dependency_reevaluation(db, case, target, now)
            self.assertEqual(reevaluation["state"], "SATISFIED")
            self.assertNotEqual(reevaluation.get("reason"), "dependency_set_unresolved")
            guard = adaptive_pre_dispatch_guard(db, case, target, {"emergency_stop": False, "auto_mode": "full"}, now)
            self.assertNotEqual(guard.get("reason"), "required_dependency_health_unknown")

            dependency_graph_persist(db, {
                "nodes": [
                    {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                    {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
                ],
                "edges": [{
                    "id": "plex-qnap", "source": "plex", "target": "qnap", "rel_type": "STORED_ON",
                    "direction": "forward", "site": "malachov", "evidence_source": "operator",
                    "discovered": now, "last_verified": now, "confidence": "CONFIRMED",
                    "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
                }],
            }, now + 1)
            dependency_health_project(db, [{
                "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
                "sample_time": now + 1, "freshness": "FRESH",
            }], now + 1)
            plex = {"id": "plex-case", "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}})}
            plex_target = {"kind": "ubuntu", "device": "plex", "unit": "plex.service"}
            failed = adaptive_dependency_reevaluation(db, plex, plex_target, now + 1)
            self.assertEqual(failed["state"], "UNSATISFIED")
            missing_db = str(Path(tmp) / "missing.db")
            adaptive_recovery_migrate(missing_db, now)
            dependency_graph_persist(missing_db, {
                "nodes": [
                    {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                    {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
                ],
                "edges": [{
                    "id": "plex-qnap-missing", "source": "plex", "target": "qnap", "rel_type": "STORED_ON",
                    "direction": "forward", "site": "malachov", "evidence_source": "operator",
                    "discovered": now, "last_verified": now, "confidence": "CONFIRMED",
                    "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
                }],
            }, now)
            missing = adaptive_dependency_reevaluation(missing_db, plex, plex_target, now)
            self.assertEqual(missing["state"], "UNKNOWN")
            self.assertEqual(missing.get("reason"), "required_health_missing")
            missing_guard = adaptive_pre_dispatch_guard(missing_db, plex, plex_target, {"emergency_stop": False, "auto_mode": "full"}, now)
            self.assertFalse(missing_guard.get("allow"))
            self.assertEqual(missing_guard.get("reason"), "required_dependency_health_unknown")
            dependency_correct(db, "plex-qnap", "reject", now + 2)
            loaded = dependency_graph_load(db, now + 2)
            self.assertFalse(any(edge.get("source") == "plex" and edge.get("confidence") == "CONFIRMED" for edge in loaded.get("edges") or []))
            rejected = adaptive_dependency_reevaluation(db, plex, plex_target, now + 2)
            self.assertEqual(rejected["state"], "SATISFIED")
            rejected_guard = adaptive_pre_dispatch_guard(db, plex, plex_target, {"emergency_stop": False, "auto_mode": "full"}, now + 2)
            self.assertNotEqual(rejected_guard.get("reason"), "required_dependency_health_unknown")

            dependency_graph_persist(db, {
                "nodes": [
                    {"id": "catalog", "node_type": "APPLICATION", "site": "malachov", "label": "catalog"},
                    {"id": "catalog-db", "node_type": "DATABASE", "site": "malachov", "label": "catalog-db"},
                ],
                "edges": [{
                    "id": "catalog-db-edge", "source": "catalog", "target": "catalog-db", "rel_type": "REQUIRES_DATABASE",
                    "direction": "forward", "site": "malachov", "evidence_source": "learned",
                    "discovered": now + 3, "last_verified": now + 3, "confidence": "INFERRED",
                    "verification_status": "observed", "conditions": "{}", "criticality": "mandatory",
                }],
            }, now + 3)
            dependency_health_project(db, [{
                "asset": "catalog-db", "site": "malachov", "status": "FAILED", "source": "nas_health",
                "sample_time": now + 3, "freshness": "FRESH",
            }], now + 3)
            catalog = {"id": "catalog-case", "generation": 1, "fingerprint": "fp-catalog", "event": json.dumps({"labels": {"site": "malachov"}})}
            inferred = adaptive_dependency_reevaluation(db, catalog, {"kind": "ubuntu", "device": "catalog", "unit": "catalog.service"}, now + 3)
            self.assertEqual(inferred["state"], "SATISFIED")
            self.assertFalse(inferred.get("upstream_unhealthy"))

    def test_escalation_recorder_writes_canonical_failed_attempt(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_record_escalation
        from resolver.domain.recovery.identity import adaptive_recovery_identity
        from resolver.learning_quality import failed_attempt_lookup, failed_attempt_record_on

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "fail.db")
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE incidents (id TEXT PRIMARY KEY, event TEXT)")
            conn.execute("CREATE TABLE recovery_reservation_history (seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT, observed REAL)")
            event = json.dumps({"labels": {"site": "malachov", "alertname": "InfraOps Technitium stopped", "instance": "dns1:9100", "infraops_action": "recover_technitium"}})
            conn.execute("INSERT INTO incidents VALUES ('inc-fail', ?)", (event,))
            conn.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','inc-fail',1,'dispatch-1','claimed',1)"
            )
            host = {
                "resolver_service_target": lambda labels: {"kind": "technitium", "device": "dns1", "unit": "dns.service"},
                "repair_runbook_classification": lambda kind, action: "technitium_service_start",
                "adaptive_recovery_identity": adaptive_recovery_identity,
                "failed_attempt_record_on": failed_attempt_record_on,
            }
            payload = adaptive_runtime_record_escalation(conn, "inc-fail", 1, "dispatch-1", "fp-fail", host, 1_700_000_100)
            conn.commit()
            conn.close()
            self.assertEqual(payload["action_id"], "technitium_service_start")
            self.assertEqual(payload["outcome_state"], "VERIFIED_FAILURE")
            identity = adaptive_recovery_identity("malachov", "technitium", "dns1", "dns.service", "start")
            lookup = failed_attempt_lookup(db_path, "fp-fail", identity["action_id"], identity["target_hash"], identity["enrollment_digest"], 1_700_000_110)
            self.assertEqual(lookup["state"], "VERIFIED_FAILURE")
            self.assertTrue(lookup["blocked"])


if __name__ == "__main__":
    unittest.main()
