"""AUD-001–028 regression coverage for deep audit remediation."""
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from resolver.forward_recovery import sequence_schema
from resolver.executor_guard import forward_recovery_quarantine, forward_sequence_has_unresolved_claims
from resolver.continuous_inspection import (
    continuous_inspection_collect,
    continuous_inspection_enrollment,
    continuous_inspection_resolve_recovered,
    continuous_inspection_commit_incidents,
    continuous_inspection_snapshot,
)
from resolver.wan_autonomous_healing import wan_failure_diagnosis
from resolver.wan_recovery import wan_recovery_enrollment
from resolver.worker_inputs import live_payload_or_skip
from resolver.recovery_orchestration import recovery_reservation_schema


class Aud001TokenSchemaMigration(unittest.TestCase):
    def test_upgrade_from_five_column_schema_preserves_history(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        with sqlite3.connect(db_path) as db:
            db.execute(
                """CREATE TABLE forward_step_tokens (
                    dispatch TEXT PRIMARY KEY, target TEXT NOT NULL, token INTEGER NOT NULL UNIQUE,
                    sequence_id TEXT NOT NULL, step INTEGER NOT NULL)"""
            )
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step) VALUES (?,?,?,?,0)",
                ("a" * 64, "service:dns1", 1, "s" * 64),
            )
            sequence_schema(db)
            cols = {r[1] for r in db.execute("PRAGMA table_info(forward_step_tokens)")}
            self.assertIn("logical_step", cols)
            self.assertIn("operation", cols)
            row = db.execute(
                "SELECT dispatch,target,token,sequence_id,step,logical_step,operation FROM forward_step_tokens"
            ).fetchone()
            self.assertEqual(row[0], "a" * 64)
            self.assertIsNone(row[5])
            self.assertIsNone(row[6])
            # Idempotent second migration
            sequence_schema(db)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM forward_step_tokens").fetchone()[0], 1)
            # Named insert for new claims
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,1,'dns2','start')",
                ("b" * 64, "service:dns2", 2, "s" * 64),
            )
            ambiguous = db.execute(
                "SELECT COUNT(*) FROM forward_step_tokens WHERE logical_step IS NULL OR operation IS NULL"
            ).fetchone()[0]
            self.assertEqual(ambiguous, 1)

    def test_concurrent_schema_initialization(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        errors = []

        def worker():
            try:
                with sqlite3.connect(db_path, timeout=10) as db:
                    sequence_schema(db)
                    db.commit()
            except Exception as exc:  # noqa: BLE001 — collect for assertion
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        with sqlite3.connect(db_path) as db:
            cols = {r[1] for r in db.execute("PRAGMA table_info(forward_step_tokens)")}
        self.assertTrue({"logical_step", "operation"} <= cols)


class Aud005DegradedQuarantine(unittest.TestCase):
    def test_degraded_with_unverified_claim_stays_quarantined(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        sequence = "c" * 64
        with sqlite3.connect(db_path) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','degraded',1,10)", (sequence,))
            token = db.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','case',1,?,?,10)",
                ("d" * 64, "forward_claimed"),
            ).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                ("d" * 64, "service:dns1", token, sequence),
            )
            # Claimed step never verified
            db.execute(
                "INSERT INTO recovery_sequence_steps VALUES (?,?,?,?,?)",
                (sequence, 0, "d" * 64, "claimed", 10),
            )
            self.assertTrue(forward_sequence_has_unresolved_claims(db, sequence))
            self.assertTrue(forward_recovery_quarantine(db))

    def test_degraded_with_verified_claims_releases_domain(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        sequence = "e" * 64
        with sqlite3.connect(db_path) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','degraded',1,10)", (sequence,))
            token = db.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','case',1,?,?,10)",
                ("f" * 64, "forward_claimed"),
            ).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                ("f" * 64, "service:dns1", token, sequence),
            )
            db.execute(
                "INSERT INTO recovery_sequence_steps VALUES (?,?,?,?,?)",
                (sequence, 0, "f" * 64, "verified", 10),
            )
            self.assertFalse(forward_recovery_quarantine(db))


class Aud002SiteScopedInspection(unittest.TestCase):
    def test_same_hostname_two_sites_isolated(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        enrollment = [
            {"target": "ap1", "site": "bernolakovo", "checks": ["wireless_availability"], "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60},
            {"target": "ap1", "site": "malachov", "checks": ["wireless_availability"], "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60},
        ]
        obs = {
            "bernolakovo:ap1": {"wireless_availability": {"status": "healthy", "evidence": True, "observed": 1000.0}},
            "malachov:ap1": {"wireless_availability": {"status": "down", "evidence": True, "observed": 1000.0}},
        }
        results = continuous_inspection_collect(db_path, enrollment, obs, now=1000.0)
        by_site = {(r["site"], r["target"]): r for r in results}
        self.assertFalse(by_site[("bernolakovo", "ap1")]["incident_candidate"])
        self.assertTrue(by_site[("malachov", "ap1")]["incident_candidate"])
        snap = continuous_inspection_snapshot(db_path, now=1000.0)
        sites = {(t["site"], t["target"]) for t in snap["targets"]}
        self.assertEqual(sites, {("bernolakovo", "ap1"), ("malachov", "ap1")})

    def test_legacy_target_only_rows_quarantined(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE continuous_inspection_latest (target TEXT PRIMARY KEY, observed REAL, result TEXT)"
            )
            db.execute(
                "INSERT INTO continuous_inspection_latest VALUES (?,?,?)",
                ("ap1", 900.0, json.dumps({"target": "ap1", "status": "unknown"})),
            )
            db.execute(
                "CREATE TABLE continuous_inspection_schedule (target TEXT PRIMARY KEY, next_due REAL, last_attempt REAL, last_success REAL, attempts_hour INTEGER, window_start REAL)"
            )
        continuous_inspection_collect(
            db_path,
            [{"target": "ap1", "site": "bernolakovo", "checks": ["wireless_availability"], "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60}],
            {"bernolakovo:ap1": {"wireless_availability": {"status": "healthy", "evidence": True, "observed": 1000.0}}},
            now=1000.0,
        )
        snap = continuous_inspection_snapshot(db_path, now=1000.0)
        self.assertTrue(any(a["target"] == "ap1" for a in snap["ambiguous_legacy"]))
        self.assertTrue(any(t["site"] == "bernolakovo" for t in snap["targets"]))


class Aud003004ResolveLifecycle(unittest.TestCase):
    def _case_db(self):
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
                "CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)"
            )
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False}),),
            )
        return db_path

    def test_blocks_close_during_active_dispatch(self):
        db_path = self._case_db()
        result = {
            "incident_candidate": True,
            "incidents": [{
                "target": "dns1", "site": "bernolakovo", "check": "dns_resolution",
                "status": "down", "observation_time": 1000.0,
            }],
        }
        created = continuous_inspection_commit_incidents(db_path, [result], now=1000.0)
        self.assertEqual(len(created), 1)
        with sqlite3.connect(db_path) as db:
            db.execute(
                "UPDATE resolver_cases SET phase='dispatching',operation=? WHERE id=?",
                ("op1", created[0]),
            )
        closed = continuous_inspection_resolve_recovered(
            db_path,
            [{
                "site": "bernolakovo", "target": "dns1", "skipped": False,
                "findings": [{"check": "dns_resolution", "status": "healthy", "fresh": True, "evidence": True, "observation_time": 1100.0}],
            }],
            now=1100.0,
        )
        self.assertEqual(closed, [])


class Aud007WanFreshness(unittest.TestCase):
    def test_stale_probes_rejected(self):
        binding = wan_recovery_enrollment([{
            "instance": "home", "primary": "starlink", "backup": "teltonika", "lan_probe": "lan",
        }])["home"]
        stale = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "observed": 100.0},
                {"ok": False, "destination": "8.8.8.8", "path_id": "starlink", "observed": 100.0},
            ],
            {"now": 1000.0, "dns": True},
        )
        self.assertEqual(stale["reason"], "independent_probes_required")
        fresh = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "expected_wan": "starlink", "observed": 950.0},
                {"ok": False, "destination": "8.8.8.8", "path_id": "starlink", "expected_wan": "starlink", "observed": 951.0},
            ],
            {"now": 1000.0, "dns": True},
        )
        self.assertEqual(fresh["origin"], "dns")

    def test_same_destination_different_paths_not_independent(self):
        binding = wan_recovery_enrollment([{
            "instance": "home", "primary": "starlink", "backup": "teltonika", "lan_probe": "lan",
        }])["home"]
        result = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "expected_wan": "starlink", "observed": 1000.0},
                {"ok": False, "destination": "1.1.1.1", "path_id": "teltonika", "expected_wan": "teltonika", "observed": 1000.0},
            ],
            {"now": 1000.0, "dns": True},
        )
        self.assertEqual(result["reason"], "independent_probes_required")


class Aud008WorkerUnavailable(unittest.TestCase):
    def test_no_silent_empty_payload(self):
        os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", None)
        self.assertIsNone(
            live_payload_or_skip("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", "INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS", "{}")
        )


class Aud013PollingBudget(unittest.TestCase):
    def test_non_divisor_interval_uses_ceil(self):
        with self.assertRaises(ValueError):
            continuous_inspection_enrollment([{
                "target": "dns1",
                "site": "bernolakovo",
                "checks": ["dns_resolution"],
                "criticality": "high",
                "interval_seconds": 2500,
                "max_poll_per_hour": 1,
            }])


class Aud011012TelemetryValidation(unittest.TestCase):
    def test_strict_bool_and_metric_bounds(self):
        from resolver.telemetry_validation import strict_bool, packet_loss_ratio, latency_ms, rssi_dbm
        self.assertTrue(strict_bool(True, "x"))
        for bad in (0, 1, "true", "false", None, [], {}):
            with self.assertRaises(ValueError):
                strict_bool(bad, "x")
        self.assertEqual(packet_loss_ratio(0.1), 0.1)
        with self.assertRaises(ValueError):
            packet_loss_ratio(1.5)
        with self.assertRaises(ValueError):
            latency_ms(-1)
        with self.assertRaises(ValueError):
            rssi_dbm(float("nan"))


class Aud018ZyxelActionable(unittest.TestCase):
    def test_fresh_without_collection_not_actionable(self):
        from resolver.zyxel_wifi import zyxel_wifi_snapshot
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "wifi.sqlite")
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE zyxel_wifi_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
            db.execute(
                "INSERT INTO zyxel_wifi_latest VALUES ('ap',1000,?)",
                (json.dumps({
                    "site_id": "site1",
                    "detections": [{"kind": "access_point_status_unknown", "ap_id": "ap1"}],
                    "clients": [],
                    "switch_port_bindings": [],
                    "limitations": [],
                    "collection_ok": True,
                    "ap_identity_verified": True,
                    "switch_port_binding_verified": True,
                    "unknown_ap_status": True,
                }),),
            )
        snap = zyxel_wifi_snapshot(db_path, now=1000.0)
        self.assertFalse(snap["sites"][0]["actionable"])
        self.assertFalse(snap["sites"][0]["poe_cycle_authorized"])


class AudFollowupBugs(unittest.TestCase):
    def test_empty_inject_payload_stays_falsy(self):
        os.environ["INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT"] = "1"
        os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS", None)
        try:
            from resolver.worker_inputs import live_payload_or_skip, substantive_payload
            payload = live_payload_or_skip(
                "INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT",
                "INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS",
                "{}",
            )
            self.assertEqual(payload, {})
            self.assertFalse(substantive_payload(payload))
            self.assertFalse(bool(payload))
        finally:
            os.environ.pop("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", None)

    def test_emergency_stop_blocks_ci_commit(self):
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
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)", (json.dumps({"emergency_stop": True}),))
        result = {
            "incident_candidate": True,
            "incidents": [{
                "target": "dns1", "site": "bernolakovo", "check": "dns_resolution",
                "status": "down", "observation_time": 1000.0,
            }],
        }
        created = continuous_inspection_commit_incidents(db_path, [result], now=1000.0)
        self.assertEqual(created, [])

    def test_missing_settings_table_blocks_ci_commit(self):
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
        result = {
            "incident_candidate": True,
            "incidents": [{
                "target": "dns1", "site": "bernolakovo", "check": "dns_resolution",
                "status": "down", "observation_time": 1000.0,
            }],
        }
        created = continuous_inspection_commit_incidents(db_path, [result], now=1000.0)
        self.assertEqual(created, [])

    def test_concurrent_schedule_claims_are_exclusive(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        enrollment = [{
            "target": "dns1", "site": "bernolakovo", "checks": ["dns_resolution"],
            "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60,
        }]
        obs = {"dns1": {"dns_resolution": {"status": "healthy", "evidence": True, "observed": 1000.0}}}
        results = []
        errors = []

        def worker():
            try:
                results.append(continuous_inspection_collect(db_path, enrollment, obs, now=1000.0))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        polled = sum(1 for batch in results for item in batch if not item.get("skipped"))
        skipped = sum(1 for batch in results for item in batch if item.get("skipped"))
        self.assertEqual(polled, 1)
        self.assertEqual(skipped, 5)

    def test_offline_shell_embedded_in_upgrade(self):
        text = Path("upgrades/upgrade-infraops-v235.py").read_text(encoding="utf-8")
        self.assertIn("offline.html", text)
        self.assertIn("JARVIS_OFFLINE", text)
        self.assertTrue(Path("ui/offline.html").is_file())

    def test_missing_observations_do_not_wipe_latest(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        enrollment = [{
            "target": "ap1", "site": "bernolakovo", "checks": ["wireless_availability"],
            "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60,
        }]
        continuous_inspection_collect(
            db_path,
            enrollment,
            {"ap1": {"wireless_availability": {"status": "healthy", "evidence": True, "observed": 1000.0}}},
            now=1000.0,
        )
        skipped = continuous_inspection_collect(db_path, enrollment, None, now=1100.0)
        self.assertTrue(skipped[0]["skipped"])
        self.assertEqual(skipped[0]["reason"], "observation_unavailable")
        snap = continuous_inspection_snapshot(db_path, now=1100.0)
        self.assertEqual(snap["targets"][0]["findings"][0]["status"], "healthy")


class Rem001008Followups(unittest.TestCase):
    def test_dns_accept_defaults_fail_closed(self):
        from resolver.recovery_scenarios import select_recoverable_dns_peers
        out = select_recoverable_dns_peers({"dns1": "stopped", "dns2": "stopped"}, {})
        self.assertEqual(out["selected_order"], [])
        self.assertEqual(out["unreachable"], ["dns1", "dns2"])

    def test_hollow_check_dict_does_not_wipe_latest(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        enrollment = [{
            "target": "ap1", "site": "bernolakovo", "checks": ["wireless_availability"],
            "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60,
        }]
        continuous_inspection_collect(
            db_path, enrollment,
            {"ap1": {"wireless_availability": {"status": "down", "evidence": True, "observed": 1000.0}}},
            now=1000.0,
        )
        skipped = continuous_inspection_collect(
            db_path, enrollment,
            {"ap1": {"wireless_availability": {}}},
            now=1100.0,
        )
        self.assertEqual(skipped[0]["reason"], "observation_unavailable")
        snap = continuous_inspection_snapshot(db_path, now=1100.0)
        self.assertEqual(snap["targets"][0]["findings"][0]["status"], "down")

    def test_legacy_rename_collision_is_idempotent(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE continuous_inspection_latest (target TEXT PRIMARY KEY, observed REAL, result TEXT)")
            db.execute("INSERT INTO continuous_inspection_latest VALUES ('ap1',900,?)", (json.dumps({"target": "ap1"}),))
            db.execute("CREATE TABLE continuous_inspection_latest_legacy (target TEXT PRIMARY KEY, observed REAL, result TEXT)")
            db.execute(
                "CREATE TABLE continuous_inspection_schedule (target TEXT PRIMARY KEY, next_due REAL, last_attempt REAL, last_success REAL, attempts_hour INTEGER, window_start REAL)"
            )
            db.execute("CREATE TABLE continuous_inspection_schedule_legacy (target TEXT PRIMARY KEY, next_due REAL NOT NULL, last_attempt REAL, last_success REAL, attempts_hour INTEGER, window_start REAL)")
        continuous_inspection_collect(
            db_path,
            [{"target": "ap1", "site": "bernolakovo", "checks": ["wireless_availability"], "criticality": "high", "interval_seconds": 60, "max_poll_per_hour": 60}],
            {"bernolakovo:ap1": {"wireless_availability": {"status": "healthy", "evidence": True, "observed": 1000.0}}},
            now=1000.0,
        )
        snap = continuous_inspection_snapshot(db_path, now=1000.0)
        self.assertTrue(any(t["site"] == "bernolakovo" for t in snap["targets"]))

    def test_wifi_rf_unknown_is_not_outage(self):
        from resolver.wifi_rf_optimizer import wifi_rf_recommendations, wifi_rf_enrollment
        enrollment = wifi_rf_enrollment([{"site": "nebula", "protect_iot": False, "iot_macs": []}])[0]
        out = wifi_rf_recommendations(
            {"clients": [], "access_points": [{"dev_id": "ap1", "status": "unknown"}]},
            enrollment,
        )
        kinds = {r["reason"] for r in out["recommendations"]}
        self.assertIn("access_point_status_unknown", kinds)
        self.assertNotIn("access_point_outage", kinds)

    def test_router_health_worker_skips_without_inject(self):
        import os
        from resolver import mikrotik_router_health as mod
        os.environ.pop("INFRAOPS_MIKROTIK_ROUTER_HEALTH_TEST_INJECT", None)
        os.environ["INFRAOPS_MIKROTIK_ROUTER_HEALTH_OBSERVATION"] = json.dumps({
            "cpu": 90, "scripts": [], "logs": [],
        })
        # Without inject, live_payload_or_skip returns None — collect must not run.
        from resolver.worker_inputs import live_payload_or_skip, substantive_payload
        payload = live_payload_or_skip(
            "INFRAOPS_MIKROTIK_ROUTER_HEALTH_TEST_INJECT",
            "INFRAOPS_MIKROTIK_ROUTER_HEALTH_OBSERVATION",
            "{}",
        )
        self.assertIsNone(payload)
        self.assertFalse(substantive_payload(payload))
        os.environ.pop("INFRAOPS_MIKROTIK_ROUTER_HEALTH_OBSERVATION", None)

    def test_wifi_rf_density_is_not_congestion(self):
        from resolver.wifi_rf_optimizer import wifi_rf_recommendations, wifi_rf_enrollment
        enrollment = wifi_rf_enrollment([{"site": "nebula", "protect_iot": False, "iot_macs": []}])[0]
        clients = [{"band": "band5", "channel": 36, "rssi": -50} for _ in range(12)]
        out = wifi_rf_recommendations({"clients": clients, "access_points": []}, enrollment)
        kinds = {r["reason"] for r in out["recommendations"]}
        self.assertIn("high_client_density", kinds)
        self.assertNotIn("congested_channel_observed", kinds)
        congested = wifi_rf_recommendations(
            {
                "clients": [{
                    "band": "band5", "channel": 36, "rssi": -50,
                    "airtime_utilization": 0.8, "retry_rate": 0.3,
                }],
                "access_points": [],
            },
            enrollment,
        )
        self.assertIn("congested_channel_observed", {r["reason"] for r in congested["recommendations"]})

    def test_wan_same_second_returns_durable_snapshot(self):
        from resolver.wan_autonomous_healing import wan_autonomous_collect
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "wan.sqlite")
        first = wan_autonomous_collect(db_path, {"diagnosis": {"origin": "old"}}, now=100.0)
        second = wan_autonomous_collect(db_path, {"diagnosis": {"origin": "new"}}, now=100.0)
        self.assertEqual(first["diagnosis"]["origin"], "old")
        self.assertEqual(second["diagnosis"]["origin"], "old")

    def test_technitium_collect_returns_result(self):
        from resolver.technitium_fleet import technitium_fleet_collect
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "dns.sqlite")
        enrollment = [
            {"device": "dns1.local", "role": "dns1", "endpoint": "https://dns1.example"},
            {"device": "dns2.local", "role": "dns2", "endpoint": "https://dns2.example"},
        ]
        obs = {"dns1": {"available": True, "zones": ["a"]}, "dns2": {"available": True, "zones": ["a"]}}
        out = technitium_fleet_collect(db_path, enrollment, obs, now=10.0)
        self.assertIsNotNone(out)
        self.assertIn("drift", out)
        again = technitium_fleet_collect(db_path, enrollment, obs, now=10.0)
        self.assertIsNotNone(again)
        self.assertEqual(again.get("drift"), out.get("drift"))


class AudE2EScenarios(unittest.TestCase):
    """Mandatory end-to-end regression slices from the deep audit."""

    def test_starlink_outage_with_working_5g_failover(self):
        from resolver.wan_autonomous_healing import multiwan_failover_verify
        enrollment = [
            {"id": "starlink", "role": "primary", "wan_health_id": "s1", "interface": "ether1", "marks": ["wan1"]},
            {"id": "teltonika", "role": "backup", "wan_health_id": "t1", "interface": "ether2", "marks": ["wan2"]},
        ]
        out = multiwan_failover_verify(
            enrollment, True, True,
            {
                "independent_failure_evidence": True,
                "routing_via_backup": True,
                "internet_via_backup": True,
                "dns_ok": True,
                "management_ok": True,
                "hysteresis_respected": True,
                "starlink_stable_for_failback": False,
            },
        )
        self.assertTrue(out["routing_via_backup"])
        self.assertFalse(out["failback_ready"])
        self.assertFalse(out["competing_controller"])

    def test_both_wans_unavailable(self):
        from resolver.wan_autonomous_healing import complete_internet_outage
        out = complete_internet_outage({"local_ok": True, "management_ok": True}, [{"kind": "write"}])
        self.assertFalse(out["replay_queued_physical_writes"])
        self.assertFalse(out["cloud_ai_required"])

    def test_optical_wan_never_assumed(self):
        from resolver.multiwan_intelligence import multiwan_collect
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "mw.sqlite")
        enrollment = [
            {"id": "starlink", "role": "primary", "wan_health_id": "s1", "interface": "ether1", "marks": ["wan1"]},
            {"id": "teltonika", "role": "backup", "wan_health_id": "t1", "interface": "ether2", "marks": ["wan2"]},
        ]
        result = multiwan_collect(
            db_path, enrollment,
            [{"id": "s1", "status": "healthy"}, {"id": "t1", "status": "healthy"}],
            {"starlink": {"latency_ms": 40, "loss_ratio": 0.0}},
            now=10,
        )
        for path in result["paths"].values():
            self.assertFalse(path["optical_wan_assumed"])

    def test_multiwan_same_second_returns_durable(self):
        from resolver.multiwan_intelligence import multiwan_collect, multiwan_snapshot
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "mw.sqlite")
        enrollment = [
            {"id": "starlink", "role": "primary", "wan_health_id": "s1", "interface": "ether1", "marks": ["wan1"]},
            {"id": "teltonika", "role": "backup", "wan_health_id": "t1", "interface": "ether2", "marks": ["wan2"]},
        ]
        multiwan_collect(
            db_path, enrollment,
            [{"id": "s1", "status": "healthy", "observed":10,"sample_times":{"s":10}}, {"id": "t1", "status": "healthy","observed":10,"sample_times":{"t":10}}],
            {"starlink": {"latency_ms": 40, "loss_ratio": 0.0}},
            now=10,
        )
        second = multiwan_collect(
            db_path, enrollment,
            [{"id": "s1", "status": "path_unreachable"}, {"id": "t1", "status": "healthy"}],
            {"starlink": {"latency_ms": 500, "loss_ratio": 0.5}},
            now=10,
        )
        snap = multiwan_snapshot(db_path, now=10)
        self.assertEqual(second["paths"]["starlink"]["wan_status"], "healthy")
        self.assertEqual(snap["paths"]["starlink"]["wan_status"], "healthy")

    def _resume_helper(self):
        import time as time_mod
        source = Path("resolver/runtime.py").read_text(encoding="utf-8")
        start = source.index("def _resume_completed_forward_dispatch")
        end = source.index("\ndef resolver_worker_restarted")
        ns = {"sqlite3": sqlite3, "time": time_mod}
        exec(compile(source[start:end], "runtime.py", "exec"), ns)
        return ns["_resume_completed_forward_dispatch"]

    def test_resume_forward_with_null_operation(self):
        """REM-002 crash window: finalization committed, operation still NULL."""
        resume = self._resume_helper()
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        seq = "a" * 64
        contract = "c" * 64
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,fingerprint TEXT,phase TEXT,generation INTEGER,attempts INTEGER,operation TEXT,next_at REAL,started REAL,attempt_at REAL,grafana TEXT,last_received REAL,detail TEXT)"
            )
            db.execute(
                "CREATE TABLE recovery_sequences (id TEXT PRIMARY KEY,contract TEXT,state TEXT,next_step INTEGER,updated REAL)"
            )
            db.execute(
                "CREATE TABLE forward_finalizations (sequence_id TEXT PRIMARY KEY,incident TEXT,generation INTEGER,contract TEXT,evidence TEXT,created REAL)"
            )
            db.execute(
                "CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT,generation INTEGER,targets TEXT)"
            )
            db.execute(
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("case-1", "fp", "dispatching", 1, 1, None, 0, 0, 0, "firing", 0, "fwd"),
            )
            db.execute("INSERT INTO recovery_sequences VALUES (?,?,?,?,?)", (seq, contract, "completed", 2, 1.0))
            db.execute("INSERT INTO forward_finalizations VALUES (?,?,?,?,?,?)", (seq, "case-1", 1, contract, "{}", 1.0))
            db.execute("INSERT INTO forward_sequence_bindings VALUES (?,?,?,?)", (seq, "case-1", 1, "{}"))
            self.assertTrue(resume(db, "case-1", 1, None))
            row = db.execute("SELECT phase,operation,detail FROM resolver_cases WHERE id='case-1'").fetchone()
            self.assertEqual(row[0], "verifying")
            self.assertEqual(row[1], seq)
            self.assertIn("terminal", row[2])

    def test_resume_terminal_review_holds_dispatching(self):
        """RES-001: terminal_review interrupt must not escalate."""
        resume = self._resume_helper()
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        seq = "b" * 64
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,fingerprint TEXT,phase TEXT,generation INTEGER,attempts INTEGER,operation TEXT,next_at REAL,started REAL,attempt_at REAL,grafana TEXT,last_received REAL,detail TEXT)"
            )
            db.execute(
                "CREATE TABLE recovery_sequences (id TEXT PRIMARY KEY,contract TEXT,state TEXT,next_step INTEGER,updated REAL)"
            )
            db.execute(
                "CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT,generation INTEGER,targets TEXT)"
            )
            db.execute(
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("case-2", "fp", "dispatching", 1, 1, None, 0, 0, 0, "firing", 0, "fwd"),
            )
            db.execute("INSERT INTO recovery_sequences VALUES (?,?,?,?,?)", (seq, "c" * 64, "terminal_review", 2, 1.0))
            db.execute("INSERT INTO forward_sequence_bindings VALUES (?,?,?,?)", (seq, "case-2", 1, "{}"))
            self.assertTrue(resume(db, "case-2", 1, None))
            row = db.execute("SELECT phase,operation,detail FROM resolver_cases WHERE id='case-2'").fetchone()
            self.assertEqual(row[0], "dispatching")
            self.assertIsNone(row[1])
            self.assertIn("terminal_review", row[2])

    def test_resume_review_running_holds_completed_forward(self):
        """NEW-001: review_running after completed forward must not escalate."""
        resume = self._resume_helper()
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "agent.sqlite")
        seq = "d" * 64
        contract = "e" * 64
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,fingerprint TEXT,phase TEXT,generation INTEGER,attempts INTEGER,operation TEXT,next_at REAL,started REAL,attempt_at REAL,grafana TEXT,last_received REAL,detail TEXT)"
            )
            db.execute(
                "CREATE TABLE recovery_sequences (id TEXT PRIMARY KEY,contract TEXT,state TEXT,next_step INTEGER,updated REAL)"
            )
            db.execute(
                "CREATE TABLE forward_finalizations (sequence_id TEXT PRIMARY KEY,incident TEXT,generation INTEGER,contract TEXT,evidence TEXT,created REAL)"
            )
            db.execute(
                "CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT,generation INTEGER,targets TEXT)"
            )
            db.execute(
                "INSERT INTO resolver_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("case-3", "fp", "review_running", 1, 1, seq, 0, 0, 0, "firing", 0, "fwd"),
            )
            db.execute("INSERT INTO recovery_sequences VALUES (?,?,?,?,?)", (seq, contract, "completed", 2, 1.0))
            db.execute("INSERT INTO forward_finalizations VALUES (?,?,?,?,?,?)", (seq, "case-3", 1, contract, "{}", 1.0))
            db.execute("INSERT INTO forward_sequence_bindings VALUES (?,?,?,?)", (seq, "case-3", 1, "{}"))
            self.assertTrue(resume(db, "case-3", 1, seq))
            row = db.execute("SELECT phase,operation,detail FROM resolver_cases WHERE id='case-3'").fetchone()
            self.assertEqual(row[0], "review_running")
            self.assertEqual(row[1], seq)
            self.assertIn("terminal", row[2])

    def test_poe_group_claim_survives_cooldown_without_recovery(self):
        from resolver.mikrotik_poe_recovery import mikrotik_poe_collect, mikrotik_poe_snapshot
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db_path = str(Path(tmp.name) / "poe.sqlite")
        enr = [
            {
                "switch": "crs1", "port": "ether3", "endpoint": "ap1",
                "max_attempts": 3, "cooldown_seconds": 60, "redundant_group": "ap-pair",
            },
            {
                "switch": "crs1", "port": "ether4", "endpoint": "ap2",
                "max_attempts": 3, "cooldown_seconds": 60, "redundant_group": "ap-pair",
            },
        ]
        obs = [
            {
                "switch": "crs1", "port": "ether3", "endpoint": "ap1",
                "endpoint_mapped": True, "endpoint_unreachable": True, "independent_app_ok": False, "observed": 99,
            },
            {
                "switch": "crs1", "port": "ether4", "endpoint": "ap2",
                "endpoint_mapped": True, "endpoint_unreachable": True, "independent_app_ok": False, "observed": 99,
            },
        ]
        mikrotik_poe_collect(db_path, enr, obs, now=100.0)
        with sqlite3.connect(db_path) as db:
            self.assertEqual(db.execute("SELECT claimed FROM mikrotik_poe_group_claims").fetchone()[0], 100.0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM mikrotik_poe_attempts").fetchone()[0], 0)
        # Within cooldown the claim remains and blocks the peer.
        mikrotik_poe_collect(db_path, enr, obs, now=130.0)
        with sqlite3.connect(db_path) as db:
            self.assertEqual(db.execute("SELECT claimed FROM mikrotik_poe_group_claims").fetchone()[0], 100.0)
        snap = mikrotik_poe_snapshot(db_path, now=130.0)
        ports = {p["key"]: p for p in snap["ports"]}
        self.assertFalse(ports["crs1:ether4"].get("recovery_candidate"))
        self.assertFalse(ports["crs1:ether4"]["automatic_recover"])
        # Cooldown is not proof of recovery; preserve the original claim.
        mikrotik_poe_collect(db_path, enr, obs, now=200.0)
        with sqlite3.connect(db_path) as db:
            claimed = db.execute("SELECT claimed FROM mikrotik_poe_group_claims").fetchone()
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed[0], 100.0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM mikrotik_poe_attempts").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
