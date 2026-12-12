"""Regression tests for BUG-203/208–212/214–219/221–223/228–229 remediation."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from resolver.continuous_inspection import (
    continuous_inspection_collect,
    continuous_inspection_commit_incidents,
    continuous_inspection_enrollment,
    evaluate_inspection,
)
from resolver.forward_recovery import forward_recovery_tick, forward_reconcile_abandoned, sequence_schema
from resolver.hidden_problem_detection import detect_hidden_problems
from resolver.incident_evidence_confidence import classify_observation, evaluate_evidence_gate
from resolver.mikrotik_management_path import gate_network_modification
from resolver.mikrotik_port_recovery import evaluate_port_recovery, mikrotik_port_recovery_enrollment
from resolver.multiwan_intelligence import evaluate_path_quality
from resolver.recovery_eligibility import classify_recovery_eligibility
from resolver.recovery_orchestration import recovery_reservation_schema
from resolver.recovery_scenarios import recovery_scenario, select_recoverable_dns_peers
from resolver.wan_autonomous_healing import wan_failure_diagnosis
from resolver.wan_recovery import wan_recovery_enrollment
from resolver.zyxel_wifi import _detect_wifi_issues, zyxel_wifi_snapshot


class Bug203DnsPeerSelection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "agent.sqlite")
        self.sequence = "a" * 64
        self.physical = {"dns1": "service:dns1", "dns2": "service:dns2"}
        self.state = {"dns1": "unknown", "dns2": "stopped"}
        self.accepted = {"dns1": False, "dns2": True}
        with sqlite3.connect(self.db) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'dispatching','firing',1,NULL)")
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"auto_mode": "full", "emergency_stop": False}),),
            )
        self.adapters = {}
        for name in self.physical:
            def start(dispatch, n=name):
                self.state[n] = "healthy"
                return True

            self.adapters[name] = {
                "observe": Mock(side_effect=lambda n=name: self.state[n]),
                "start": Mock(side_effect=start),
                "verify": Mock(return_value=True),
                "accepted": Mock(side_effect=lambda n=name: self.accepted[n]),
            }

    def test_v1_hash_unchanged_by_v2(self):
        v1 = recovery_scenario("dns-redundancy-v1")["contract_sha256"]
        v2 = recovery_scenario("dns-redundancy-v2")["contract_sha256"]
        self.assertNotEqual(v1, v2)
        self.assertTrue(recovery_scenario("dns-redundancy-v2")["peer_selection"])

    def test_dns1_unreachable_restores_dns2_degraded(self):
        result = forward_recovery_tick(
            self.db,
            self.sequence,
            "dns-redundancy-v2",
            self.adapters,
            Mock(return_value=True),
            physical_targets=self.physical,
            incident="case",
            generation=1,
        )
        self.assertEqual(result, "degraded")
        self.assertEqual(self.state["dns2"], "healthy")
        self.adapters["dns2"]["start"].assert_called_once()
        self.adapters["dns1"]["start"].assert_not_called()
        with sqlite3.connect(self.db) as db:
            order = json.loads(db.execute("SELECT selected_order FROM forward_peer_selection").fetchone()[0])
        self.assertEqual(order, ["dns2"])

    def test_select_helper_separates_availability(self):
        out = select_recoverable_dns_peers(
            {"dns1": "unknown", "dns2": "stopped"},
            {"dns1": False, "dns2": True},
        )
        self.assertEqual(out["selected_order"], ["dns2"])
        self.assertFalse(out["redundancy_complete"])
        self.assertTrue(out["degraded_redundancy"])

    def test_v2_healthy_peer_ledger_allows_terminal_review(self):
        # DNS1 already healthy, DNS2 stopped → restore DNS2 then complete ledger.
        self.state = {"dns1": "healthy", "dns2": "stopped"}
        self.accepted = {"dns1": True, "dns2": True}
        for name in self.physical:
            def start(dispatch, n=name):
                self.state[n] = "healthy"
                return True

            self.adapters[name] = {
                "observe": Mock(side_effect=lambda n=name: self.state[n]),
                "start": Mock(side_effect=start),
                "verify": Mock(return_value=True),
                "accepted": Mock(side_effect=lambda n=name: self.accepted[n]),
            }
        result = forward_recovery_tick(
            self.db,
            self.sequence,
            "dns-redundancy-v2",
            self.adapters,
            Mock(return_value=True),
            physical_targets=self.physical,
            incident="case",
            generation=1,
        )
        self.assertEqual(result, "terminal_review")
        with sqlite3.connect(self.db) as db:
            steps = db.execute(
                "SELECT step,state FROM recovery_sequence_steps WHERE sequence_id=? ORDER BY step",
                (self.sequence,),
            ).fetchall()
        self.assertEqual(len(steps), 2)
        self.assertEqual({s[1] for s in steps}, {"verified", "observed_healthy"})


class Bug202StarvationSlots(unittest.TestCase):
    def test_new_abandoned_processed_after_101_reconciled(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        with sqlite3.connect(db_path) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)"
            )
            db.execute(
                "CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,targets TEXT NOT NULL)"
            )
            db.execute(
                """CREATE TABLE forward_reconciliation (
                sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
                previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)"""
            )
            for i in range(101):
                sid = f"{i:064x}"
                db.execute("INSERT INTO resolver_cases VALUES (?,1,'escalated','firing',1,NULL)", (f"case{i}",))
                db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','uncertain',0,?)", (sid, 10 + i))
                db.execute(
                    "INSERT INTO forward_sequence_bindings VALUES (?,?,1,?)",
                    (sid, f"case{i}", json.dumps({"dns1": "service:dns1"})),
                )
                db.execute(
                    "INSERT INTO forward_reconciliation VALUES (?,?,1,'uncertain','operator_released',?)",
                    (sid, f"case{i}", 10 + i),
                )
            new_sid = "f" * 64
            db.execute("INSERT INTO resolver_cases VALUES ('newcase',1,'escalated','firing',1,NULL)")
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','blocked',1,999)", (new_sid,))
            db.execute(
                "INSERT INTO forward_sequence_bindings VALUES (?,'newcase',1,?)",
                (new_sid, json.dumps({"dns1": "service:dns1"})),
            )
            dispatch = "e" * 64
            token = db.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','newcase',1,?,'forward_claimed',999)",
                (dispatch,),
            ).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                (dispatch, "service:dns1", token, new_sid),
            )
        result = forward_reconcile_abandoned(db_path, clock=lambda: 1000)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["sequence"], new_sid)


class Bug208215ContinuousInspection(unittest.TestCase):
    def test_live_reader_without_env_and_stale_ttl(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        enrollment = [{
            "target": "dns1",
            "site": "bernolakovo",
            "checks": ["dns_resolution"],
            "criticality": "high",
            "interval_seconds": 60,
            "max_poll_per_hour": 60,
        }]
        transport = {"payload": {
            "dns_resolution": {"status": "healthy", "evidence": True, "observed": 1000.0},
        }}

        def reader(spec):
            return transport["payload"]

        results = continuous_inspection_collect(
            db_path, enrollment, observation_reader=reader, now=1000.0
        )
        self.assertFalse(results[0]["skipped"])
        transport["payload"] = {
            "dns_resolution": {"status": "down", "evidence": True, "observed": 1061.0},
        }
        results2 = continuous_inspection_collect(
            db_path, enrollment, observation_reader=reader, now=1061.0
        )
        self.assertTrue(results2[0]["incident_candidate"])
        # Identical old payload restamped later must expire (BUG-214).
        stale = evaluate_inspection(
            continuous_inspection_enrollment(enrollment)[0],
            {"dns_resolution": {"status": "down", "evidence": True, "observed": 1000.0}},
            now=1000.0 + 901,
        )
        self.assertFalse(stale["incident_candidate"])

    def test_skip_retains_latest_and_rate_budget(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        enrollment = [{
            "target": "dns1",
            "site": "bernolakovo",
            "checks": ["dns_resolution"],
            "criticality": "high",
            "interval_seconds": 1800,
            "max_poll_per_hour": 2,
        }]
        obs = {"dns1": {"dns_resolution": {"status": "down", "evidence": True, "observed": 1000.0}}}
        continuous_inspection_collect(db_path, enrollment, obs, now=1000.0)
        continuous_inspection_collect(
            db_path,
            enrollment,
            {"dns1": {"dns_resolution": {"status": "down", "evidence": True, "observed": 2801.0}}},
            now=2801.0,
        )
        # Same hour window (attempts_hour already 2); due time elapsed but rolling cap blocks.
        skipped = continuous_inspection_collect(
            db_path,
            enrollment,
            {"dns1": {"dns_resolution": {"status": "down", "evidence": True, "observed": 3601.0}}},
            now=3601.0,
        )
        self.assertTrue(skipped[0]["skipped"])
        self.assertEqual(skipped[0]["reason"], "schedule_or_rate_budget")
        with sqlite3.connect(db_path) as db:
            stamp, raw = db.execute(
                "SELECT observed,result FROM continuous_inspection_latest WHERE site=? AND target=?",
                ("bernolakovo", "dns1"),
            ).fetchone()
        self.assertLessEqual(stamp, 2801.0)
        self.assertIn("down", raw)


class Bug209IncidentCommit(unittest.TestCase):
    def test_commit_creates_one_durable_case(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,fingerprint TEXT,phase TEXT,generation INTEGER,attempts INTEGER,operation TEXT,next_at REAL,started REAL,attempt_at REAL,grafana TEXT,last_received REAL,detail TEXT)"
            )
            db.execute(
                "CREATE TABLE incidents (id TEXT PRIMARY KEY,event TEXT,state TEXT,created REAL,updated REAL,delivery TEXT,a TEXT,b TEXT)"
            )
            db.execute(
                "CREATE TABLE resolver_episodes (id TEXT,generation INTEGER,fingerprint TEXT,started REAL,a TEXT,b TEXT)"
            )
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False}),),
            )
        result = {
            "incident_candidate": True,
            "incidents": [{
                "target": "dns1",
                "site": "bernolakovo",
                "check": "dns_resolution",
                "status": "down",
                "observation_time": 1000.0,
            }],
        }
        created = continuous_inspection_commit_incidents(db_path, [result], now=1000.0)
        self.assertEqual(len(created), 1)
        again = continuous_inspection_commit_incidents(db_path, [result], now=1001.0)
        self.assertEqual(again, [])
        self.assertTrue(result["incident_committed"])
        from resolver.continuous_inspection import continuous_inspection_resolve_recovered
        # AUD-003: healthy+fresh without evidence=True must not close.
        unverified = continuous_inspection_resolve_recovered(
            db_path,
            [{
                "site": "bernolakovo",
                "target": "dns1",
                "skipped": False,
                "incident_candidate": False,
                "findings": [{"check": "dns_resolution", "status": "healthy", "fresh": True, "evidence": False, "observation_time": 1002.0}],
            }],
            now=1002.0,
        )
        self.assertEqual(unverified, [])
        recovered = continuous_inspection_resolve_recovered(
            db_path,
            [{
                "site": "bernolakovo",
                "target": "dns1",
                "skipped": False,
                "incident_candidate": False,
                "findings": [{"check": "dns_resolution", "status": "healthy", "fresh": True, "evidence": True, "observation_time": 1002.0}],
            }],
            now=1002.0,
        )
        self.assertEqual(len(recovered), 1)
        with sqlite3.connect(db_path) as db:
            self.assertEqual(db.execute("SELECT phase FROM resolver_cases").fetchone()[0], "resolved")
            self.assertEqual(db.execute("SELECT grafana FROM resolver_cases").fetchone()[0], "none")


class Bug210211Eligibility(unittest.TestCase):
    def test_emergency_stop_unknown_blocks(self):
        enrollment = [{
            "resource_id": "dns1",
            "capability": "service_start",
            "domain": "dns",
            "physical_acceptance": True,
        }]
        incident = {"resource_id": "dns1", "evidence_sufficient": True}
        for stop in (None, "false", True):
            policy = {"emergency_stop": stop, "fencing_ok": True, "independent_verification": True}
            if stop is None:
                policy.pop("emergency_stop")
            out = classify_recovery_eligibility(enrollment, incident, policy)
            self.assertNotEqual(out["classification"], "automatically_recoverable")
            self.assertTrue(out["emergency_stop_blocks"])

    def test_physical_acceptance_from_enrollment(self):
        enrollment = [{
            "resource_id": "port1",
            "capability": "port_bounce",
            "domain": "network",
            "physical_acceptance": False,
        }]
        incident = {"resource_id": "port1", "evidence_sufficient": True, "requires_physical_acceptance": False}
        policy = {"emergency_stop": False, "fencing_ok": True, "independent_verification": True, "maintenance_restricted": False, "recovery_in_progress": False}
        out = classify_recovery_eligibility(enrollment, incident, policy)
        self.assertEqual(out["classification"], "operator_approval_required")
        self.assertEqual(out["reason"], "physical_acceptance_pending")


class Bug212228EvidenceAndMgmt(unittest.TestCase):
    def test_missing_timestamp_fails_closed(self):
        classified = classify_observation({"independently_verified": True})
        self.assertFalse(classified["valid"])
        with self.assertRaises(ValueError):
            evaluate_evidence_gate(
                [{"action": "recover_dns", "minimum_classes": ["independently_verified"]}],
                "recover_dns",
                ["not-a-dict"],
            )
        denied = evaluate_evidence_gate(
            [{"action": "recover_dns", "minimum_classes": ["independently_verified"]}],
            "recover_dns",
            [{"independently_verified": True, "observed": None}],
        )
        self.assertFalse(denied["allowed"])

    def test_empty_mgmt_graph_blocks(self):
        enrollment = [{
            "executor_id": "nuc",
            "management_device": "ccr",
            "depends_on": [],
            "oob_path": False,
        }]
        out = gate_network_modification(
            enrollment,
            {"executor_id": "nuc", "target_kind": "interface", "target_name": "ether8"},
            {"independent_recovery": True, "graph_complete": True, "graph_fresh": True},
        )
        self.assertFalse(out["allowed"])


class Bug204205206Zyxel(unittest.TestCase):
    def test_unknown_status_not_outage(self):
        detections = _detect_wifi_issues([{"dev_id": "ap1", "status": "UNKNOWN"}], [])
        self.assertEqual(detections[0]["kind"], "access_point_status_unknown")

    def test_client_density_not_congestion(self):
        clients = [{"band": "5G", "channel": 36, "rssi": -50} for _ in range(12)]
        detections = _detect_wifi_issues([], clients)
        kinds = {d["kind"] for d in detections}
        self.assertIn("high_client_density", kinds)
        self.assertNotIn("rf_congestion", kinds)

    def test_stale_snapshot_clears_actionable(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "wifi.sqlite")
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE zyxel_wifi_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
            db.execute(
                "INSERT INTO zyxel_wifi_latest VALUES ('ap',100,?)",
                (json.dumps({
                    "detections": [{"kind": "access_point_outage"}],
                    "clients": [{"mac": "aa"}],
                    "switch_port_bindings": [{"ap_id": "ap", "switch": "crs", "port": "1"}],
                    "limitations": [],
                }),),
            )
        snap = zyxel_wifi_snapshot(db_path, now=100 + 1000)
        self.assertEqual(snap["sites"][0]["detections"], [])
        self.assertTrue(snap["sites"][0]["historical_only"])


class Bug216219WanDns(unittest.TestCase):
    def test_missing_dns2_not_drift(self):
        out = detect_hidden_problems(
            [{"detector_id": "d1", "kind": "dns_config_inconsistency", "target": "dns"}],
            {"d1": {"evidence": True, "dns1": {"a": 1}, "dns2": None}},
        )
        self.assertEqual(out["problems"], [])

    def test_incomplete_metrics_not_acceptable(self):
        self.assertEqual(evaluate_path_quality({"throughput_mbps": 100})["quality"], "partial")
        self.assertEqual(evaluate_path_quality({"loss_ratio": 2})["quality"], "unknown")
        self.assertEqual(evaluate_path_quality({"loss_ratio": float("nan")})["quality"], "unknown")

    def test_duplicate_wan_probes_rejected(self):
        binding = wan_recovery_enrollment([{
            "instance": "home", "primary": "starlink", "backup": "teltonika", "lan_probe": "lan",
        }])["home"]
        out = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "observed": 1000.0},
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "observed": 1000.0},
            ],
            {"dns": True, "starlink": True},
        )
        self.assertEqual(out["reason"], "independent_probes_required")


class Bug229PortRecovery(unittest.TestCase):
    def test_historical_crc_and_string_path(self):
        access = mikrotik_port_recovery_enrollment([{
            "instance": "crs1:ether8", "device": "crs1", "interface": "ether8",
            "expected_enabled": True, "role": "access",
        }])[0]
        hist = evaluate_port_recovery(access, {"crc_errors": 9})
        self.assertFalse(hist["automatic_recover"])
        with self.assertRaises(ValueError):
            evaluate_port_recovery(access, {"link_down": True}, independent_path="false")


class Bug221222ServiceWorker(unittest.TestCase):
    def test_sw_owns_jarvis_shell_namespace(self):
        text = Path("ui/sw.js").read_text(encoding="utf-8")
        self.assertIn("jarvis-shell-", text)
        self.assertIn("isOwnedShellCache", text)
        self.assertIn("redirect: 'manual'", text)
        self.assertIn("Live infrastructure status is unavailable", text)


class BugDnsDegradedQuarantine(unittest.TestCase):
    def test_degraded_does_not_quarantine_write_domain(self):
        from resolver.executor_guard import forward_recovery_quarantine
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        sequence = "a" * 64
        with sqlite3.connect(db_path) as db:
            sequence_schema(db)
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','degraded',2,10)", (sequence,))
            self.assertFalse(forward_recovery_quarantine(db))

    def test_later_peer_restore_can_still_pick_earlier_peer(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        sequence = "b" * 64
        physical = {"dns1": "service:dns1", "dns2": "service:dns2"}
        state = {"dns1": "unknown", "dns2": "stopped"}
        accepted = {"dns1": False, "dns2": True}
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'dispatching','firing',1,NULL)")
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"auto_mode": "full", "emergency_stop": False}),),
            )
        adapters = {}
        for name in physical:
            def start(dispatch, n=name):
                state[n] = "healthy"
                return True

            adapters[name] = {
                "observe": Mock(side_effect=lambda n=name: state[n]),
                "start": Mock(side_effect=start),
                "verify": Mock(return_value=True),
                "accepted": Mock(side_effect=lambda n=name: accepted[n]),
            }
        first = forward_recovery_tick(
            db_path, sequence, "dns-redundancy-v2", adapters, Mock(return_value=True),
            physical_targets=physical, incident="case", generation=1,
        )
        self.assertEqual(first, "degraded")
        # DNS1 becomes recoverable later — must not be skipped forever by cursor.
        state["dns1"] = "stopped"
        accepted["dns1"] = True
        # Re-open pending by resetting degraded→pending for the regression scenario.
        with sqlite3.connect(db_path) as db:
            db.execute("UPDATE recovery_sequences SET state='pending',next_step=0 WHERE id=?", (sequence,))
        second = forward_recovery_tick(
            db_path, sequence, "dns-redundancy-v2", adapters, Mock(return_value=True),
            physical_targets=physical, incident="case", generation=1,
        )
        self.assertEqual(second, "terminal_review")
        adapters["dns1"]["start"].assert_called()


class Bug235WorkerInject(unittest.TestCase):
    def test_observations_ignored_without_inject(self):
        import os
        from resolver.worker_inputs import live_payload_or_skip
        os.environ["INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS"] = '{"d1":{"evidence":true}}'
        os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", None)
        self.assertIsNone(
            live_payload_or_skip(
                "INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT",
                "INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS",
                "{}",
            )
        )
        os.environ["INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT"] = "1"
        self.assertEqual(
            live_payload_or_skip(
                "INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT",
                "INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS",
                "{}",
            )["d1"]["evidence"],
            True,
        )
        os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", None)
        os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS", None)
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        os.environ["INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT"] = "1"
        with self.assertRaises(RuntimeError):
            live_payload_or_skip(
                "INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT",
                "INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS",
                "{}",
            )
        os.environ.pop("INFRAOPS_DEPLOYMENT", None)
        os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", None)


if __name__ == "__main__":
    unittest.main()
