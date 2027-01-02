"""JARVIS 3.1 adaptive recovery scenarios with isolated SQLite and a deterministic clock."""
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from resolver.adaptive_recovery import (
    adaptive_apply_runtime_decision,
    adaptive_cooldown_get,
    adaptive_cooldown_start,
    adaptive_feedback_record,
    adaptive_learning_stats,
    adaptive_memory_lookup,
    adaptive_memory_record,
    adaptive_pre_dispatch_guard,
    adaptive_recovery_decide,
    adaptive_recovery_migrate,
    adaptive_recovery_mode,
    adaptive_slovak_explanation,
    adaptive_stability_observe,
    adaptive_stability_project,
    adaptive_stability_schedule,
    adaptive_failed_attempt_lookup,
    adaptive_failed_attempt_record_on,
    render_adaptive_prometheus,
    adaptive_metrics_snapshot,
)
from resolver.learning_quality import failed_attempt_blocks, failed_attempt_record
from resolver.recovery_strategy import recovery_strategy_with_negatives


NOW = 1_700_000_000


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()



def _observe_bound(database, incident, generation, checkpoint, sample, now=None):
    import sqlite3
    from contextlib import closing
    payload = dict(sample or {})
    with closing(sqlite3.connect(database)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT site,environment,target_identity,enrollment_digest,action_id,dispatch_id,device FROM adaptive_stability WHERE incident=? AND generation=? AND checkpoint=?",
            (incident, generation, checkpoint),
        ).fetchone()
    payload.setdefault("incident", incident)
    payload.setdefault("generation", generation)
    if row:
        payload.setdefault("site", row["site"])
        payload.setdefault("environment", row["environment"] or "default")
        payload.setdefault("target_identity", row["target_identity"] or row["device"])
        payload.setdefault("enrollment_digest", row["enrollment_digest"] or "test-enrollment")
        payload.setdefault("action_id", row["action_id"])
        payload.setdefault("dispatch_id", row["dispatch_id"] or row["action_id"])
        payload.setdefault("recovery_episode", str(incident) + ":" + str(generation))
    payload.setdefault("source", payload.get("source") or "probe")
    if payload.get("sample_time") is None and now is not None:
        payload["sample_time"] = now
    return adaptive_stability_observe(database, incident, generation, checkpoint, payload, now)


class AdaptiveRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "agent.db")
        adaptive_recovery_migrate(self.db, NOW)
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ.pop("INFRAOPS_ADAPTIVE_RECOVERY_SITES", None)

    def record(self, generation, outcome="VERIFIED_SUCCESS", site="malachov", device="dns1", fingerprint="fp", stability=1800, verification="independent"):
        return adaptive_memory_record(
            self.db,
            {
                "incident": "inc-%s-%s" % (device, generation),
                "generation": generation,
                "site": site,
                "device": device,
                "service": device,
                "fingerprint": fingerprint,
                "enrollment_digest": digest("enroll-" + device),
                "outcome_state": outcome,
                "verification_result": verification,
                "stability_seconds": stability,
                "action_id": "linux_service_start",
                "recovery_seconds": 40,
                "evidence_ts": NOW - 100 + generation,
            },
            NOW,
        )

    def test_two_independently_verified_stable_recoveries(self):
        self.record(1)
        self.record(2)
        lookup = adaptive_memory_lookup(self.db, site="malachov", device="dns1", fingerprint="fp", enrollment_digest=digest("enroll-dns1"), now=NOW)
        self.assertEqual(len(lookup["exact"]), 2)
        decision = adaptive_recovery_decide(
            {
                "mode": "ENFORCED",
                "emergency_stop": False,
                "memory_status": "OK",
                "stable_verified_count": 2,
                "existing_fast_path_ok": True,
                "evidence_fresh": True,
            },
            NOW,
        )
        self.assertEqual(decision["decision"], "REUSE_VERIFIED_RUNBOOK")
        self.assertEqual(decision["authority"], "none")

    def test_failed_repair_followed_by_repeated_incident(self):
        failed_attempt_record(self.db, "fp", "linux_service_start", digest("t"), digest("e"), "escalated", NOW - 10)
        verdict = adaptive_failed_attempt_lookup(self.db, "fp", "linux_service_start", digest("t"), digest("e"), NOW)
        self.assertTrue(verdict["blocked"])
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "failed_attempt_blocked": True, "memory_status": "OK"}, NOW)
        self.assertEqual(decision["decision"], "SUPPRESS_REPEATED_REPAIR")

    def test_negative_memory_precedes_all_feedback(self):
        from resolver.infrastructure.persistence.recovery_memory import FEEDBACK_VERDICTS
        for verdict in FEEDBACK_VERDICTS:
            for restriction in ({"failed_attempt_blocked": True}, {"cooldown": {"active": True}}):
                with self.subTest(verdict=verdict, restriction=restriction):
                    decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "memory_status": "OK", "operator_feedback": verdict, **restriction}, NOW)
                    self.assertEqual(decision["decision"], "SUPPRESS_REPEATED_REPAIR")

    def test_feedback_cannot_bypass_runtime_guard_for_each_target_kind(self):
        from resolver.adaptive_recovery import adaptive_runtime_context_from_case
        from resolver.infrastructure.persistence.recovery_memory import FEEDBACK_VERDICTS
        settings = {"emergency_stop": False, "auto_mode": "full"}
        targets = ({"kind": "ubuntu", "device": "dns1", "unit": "dns1"},
                   {"kind": "docker", "device": "plex", "service": "plex"},
                   {"kind": "alloy", "device": "alloy", "service": "alloy"})
        for target in targets:
            for verdict in FEEDBACK_VERDICTS:
                with self.subTest(target=target, verdict=verdict):
                    fingerprint = "fp-" + target["device"] + "-" + verdict
                    case = {"id": fingerprint, "generation": 1, "fingerprint": fingerprint, "event": json.dumps({"labels": {"site": "malachov"}})}
                    context = adaptive_runtime_context_from_case(case, target, settings, [], self.db, NOW)
                    failed_attempt_record(self.db, fingerprint, context["action_id"], context["target_hash"], context["enrollment_digest"], "verification_failed", NOW)
                    adaptive_feedback_record(self.db, case["id"], 1, verdict, "", NOW, operator="operator-1", site="malachov", target=target["device"], fingerprint=fingerprint)
                    guard = adaptive_pre_dispatch_guard(self.db, case, target, settings, NOW)
                    self.assertFalse(guard["allow"])
                    self.assertEqual(guard["reason"], "same_action_failed_or_relapsed")

    def test_recovery_followed_by_relapse_after_eight_minutes(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "linux_service_start", NOW, NOW)
        _observe_bound(self.db, "inc", 1, "m5", {"status": "unhealthy", "sample_time": NOW + 480}, NOW + 480)
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 480, recurrent=True)
        self.assertEqual(projected["state"], "RELAPSED")
        cool = adaptive_cooldown_start(self.db, "malachov", "dns1", "fp", "linux_service_start", digest("e"), "relapse", NOW + 480)
        again = adaptive_cooldown_start(self.db, "malachov", "dns1", "fp", "linux_service_start", digest("e"), "relapse", NOW + 500)
        self.assertEqual(cool["expires"], again["expires"])
        self.assertFalse(again["extended"])

    def test_relapse_survives_unknown_healthy_and_restart(self):
        from resolver.infrastructure.persistence.recovery_memory import adaptive_memory_finalize
        self.record(1, outcome="UNVERIFIED", stability=None)
        incident = "inc-dns1-1"
        adaptive_stability_schedule(self.db, incident, 1, "malachov", "dns1", "linux_service_start", NOW, NOW)
        first = _observe_bound(self.db, incident, 1, "m5", {"status": "unhealthy", "sample_time": NOW + 300}, NOW + 300)
        self.assertEqual(first["projection"], "relapsed")
        for checkpoint, sample, stamp in (("m5", {"status": "unknown"}, NOW + 301),
                                          ("m5", {"status": "healthy", "sample_time": NOW + 302}, NOW + 302),
                                          ("m30", {"status": "healthy", "sample_time": NOW + 1800}, NOW + 1800)):
            self.assertEqual(_observe_bound(self.db, incident, 1, checkpoint, sample, stamp)["projection"], "relapsed")
        self.assertEqual(adaptive_stability_project(self.db, incident, 1, NOW + 1800)["state"], "RELAPSED")
        self.assertEqual(adaptive_memory_finalize(self.db, incident, 1, "VERIFIED_SUCCESS", 1800, NOW + 1800)["reason"], "relapse_preserved")
        self.assertTrue(adaptive_memory_finalize(self.db, incident, 1, "RELAPSED", None, NOW + 1800)["updated"])
        self.assertEqual(adaptive_memory_finalize(self.db, incident, 1, "UNVERIFIED", None, NOW + 1801)["reason"], "relapse_preserved")

    def test_same_device_name_at_another_site(self):
        self.record(1, site="malachov", device="dns1")
        lookup = adaptive_memory_lookup(self.db, site="bernolakovo", device="dns1", fingerprint="fp", enrollment_digest=digest("enroll-dns1"), now=NOW)
        self.assertEqual(lookup["exact"], [])

    def test_changed_enrollment_configuration(self):
        self.record(1)
        lookup = adaptive_memory_lookup(self.db, site="malachov", device="dns1", fingerprint="fp", enrollment_digest=digest("changed"), now=NOW)
        self.assertEqual(lookup["exact"], [])

    def test_missing_historical_evidence(self):
        lookup = adaptive_memory_lookup(self.db, site="malachov", device="dns1", fingerprint="fp", enrollment_digest=digest("enroll-dns1"), now=NOW)
        self.assertEqual(lookup["status"], "EMPTY")
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "memory_status": "OK", "stable_verified_count": 0, "existing_fast_path_ok": False}, NOW)
        self.assertEqual(decision["decision"], "DIAGNOSE_FIRST")

    def test_unavailable_memory_database(self):
        missing = str(Path(self.tmp.name) / "missing" / "no.db")
        lookup = adaptive_memory_lookup(missing, site="malachov", device="dns1", fingerprint="fp", enrollment_digest=digest("e"), now=NOW)
        self.assertEqual(lookup["status"], "MEMORY_UNAVAILABLE")
        verdict = adaptive_failed_attempt_lookup(self.db + ".absent", "fp", "op", digest("t"), digest("e"), NOW)
        self.assertEqual(verdict["state"], "MEMORY_UNAVAILABLE")
        self.assertTrue(verdict["blocked"])

    def test_sqlite_concurrency_and_rollback(self):
        errors = []
        def writer(n):
            try:
                self.record(n)
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=writer, args=(i,)) for i in range(1, 6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO adaptive_feedback(incident,generation,verdict,reason,submitted) VALUES ('x',1,'helpful','',1)")
            conn.rollback()
            count = conn.execute("SELECT COUNT(*) FROM adaptive_feedback").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 0)

    def test_corrupted_historical_records(self):
        self.record(1)
        with sqlite3.connect(self.db) as conn:
            conn.execute("UPDATE adaptive_incident_memory SET integrity='deadbeef'")
        lookup = adaptive_memory_lookup(self.db, site="malachov", device="dns1", fingerprint="fp", enrollment_digest=digest("enroll-dns1"), now=NOW)
        self.assertEqual(lookup["exact"], [])

    def test_duplicate_incident_notifications(self):
        first = self.record(1)
        second = self.record(1)
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])

    def test_concurrent_recovery_workers(self):
        self.test_sqlite_concurrency_and_rollback()

    def test_process_restart_during_verification(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 10)
        self.assertEqual(projected["state"], "OBSERVE_RECOVERY")

    def test_process_restart_during_cooldown(self):
        started = adaptive_cooldown_start(self.db, "malachov", "dns1", "fp", "op", digest("e"), "relapse", NOW)
        loaded = adaptive_cooldown_get(self.db, "malachov", "dns1", "fp", "op", digest("e"), NOW + 10)
        self.assertTrue(loaded["active"])
        self.assertEqual(loaded["expires"], started["expires"])

    def test_disabled_sites_do_not_starve_due_checkpoints(self):
        import runpy
        from resolver.infrastructure.persistence.recovery_memory import adaptive_process_stability_due
        for index in range(55):
            adaptive_stability_schedule(self.db, "disabled-%03d" % index, 1, "disabled", "dns1", "op", NOW, NOW)
            adaptive_stability_schedule(self.db, "enabled-%03d" % index, 1, "enabled", "dns1", "op", NOW, NOW)
        observed = []
        sample = lambda item: observed.append(item["incident"]) or {"status": "unknown"}
        mode = lambda site: "DISABLED" if site == "disabled" else "ENFORCED"
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        runtime = {}
        for module in ("domain/contracts/observation_clock", "application/ports/recovery_memory", "infrastructure/persistence/recovery_memory"):
            exec(load(module), runtime)
        generated_due = runtime["adaptive_stability_due"](self.db, NOW + 300, mode)
        self.assertEqual([item["incident"] for item in generated_due], ["enabled-%03d" % index for index in range(50)])
        first = adaptive_process_stability_due(self.db, sample, mode, NOW + 300)
        second = adaptive_process_stability_due(self.db, sample, mode, NOW + 300)
        self.assertEqual(len(first), 50)
        self.assertEqual(len(second), 5)
        self.assertEqual(observed, ["enabled-%03d" % index for index in range(55)])

    def test_emergency_stop_during_planning(self):
        decision = adaptive_recovery_decide({"emergency_stop": True, "mode": "ENFORCED"}, NOW)
        self.assertEqual(decision["decision"], "ESCALATE_TO_OPERATOR")
        self.assertEqual(decision["policy_verdict"], "preserve_restriction")

    def test_emergency_stop_immediately_before_dispatch(self):
        guard = adaptive_pre_dispatch_guard(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": "{}"}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": True, "auto_mode": "full"}, NOW)
        self.assertFalse(guard["allow"])

    def test_upstream_dependency_failure(self):
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "upstream_unhealthy": True, "memory_status": "OK"}, NOW)
        self.assertEqual(decision["decision"], "INVESTIGATE_UPSTREAM")

    def test_spontaneous_service_recovery(self):
        self.record(1, outcome="SPONTANEOUS_RECOVERY", verification=None, stability=None)
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "stable_verified_count": 0, "memory_status": "OK"}, NOW)
        self.assertNotEqual(decision["decision"], "REUSE_VERIFIED_RUNBOOK")

    def test_stale_monitoring_evidence(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        result = _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW - 1000}, NOW + 300)
        self.assertEqual(result["projection"], "unknown")

    def test_missing_monitoring_samples(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        result = _observe_bound(self.db, "inc", 1, "m5", {"status": "unknown"}, NOW + 300)
        self.assertEqual(result["projection"], "unknown")
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 400)
        self.assertEqual(projected["state"], "INSUFFICIENT_EVIDENCE")

    def test_alternative_remediation_unavailable(self):
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "failed_attempt_blocked": True, "diagnostics_exhausted": True, "memory_status": "OK"}, NOW)
        self.assertEqual(decision["decision"], "ESCALATE_TO_OPERATOR")

    def test_conflicting_historical_outcomes(self):
        self.record(1, outcome="VERIFIED_SUCCESS")
        self.record(2, outcome="VERIFIED_FAILURE", verification="failed", stability=None)
        lookup = adaptive_memory_lookup(self.db, site="malachov", device="dns1", fingerprint="fp", enrollment_digest=digest("enroll-dns1"), now=NOW)
        states = {row["outcome_state"] for row in lookup["exact"]}
        self.assertEqual(states, {"VERIFIED_SUCCESS", "VERIFIED_FAILURE"})

    def test_operator_feedback_deduplication(self):
        first = adaptive_feedback_record(self.db, "inc", 1, "helpful", "ok", NOW, operator="operator-1", site="malachov", target="dns1", fingerprint="fp", decision="DIAGNOSE_FIRST")
        second = adaptive_feedback_record(self.db, "inc", 1, "helpful", "again", NOW + 1, operator="operator-1", site="malachov", target="dns1", fingerprint="fp", decision="DIAGNOSE_FIRST")
        self.assertTrue(first["recorded"])
        self.assertFalse(second["grants_authority"])
        with sqlite3.connect(self.db) as conn:
            count = conn.execute("SELECT COUNT(*) FROM adaptive_feedback").fetchone()[0]
        self.assertEqual(count, 1)

    def test_shadow_mode_zero_physical_execution(self):
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "SHADOW"
        applied = adaptive_apply_runtime_decision(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], False, NOW)
        self.assertTrue(applied["shadow"])
        self.assertFalse(applied["block_dispatch"])
        guard = adaptive_pre_dispatch_guard(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": "{}"}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertTrue(guard["allow"])

    def test_site_override_uses_canonical_identity_and_rejects_conflicts(self):
        from resolver.domain.recovery.identity import adaptive_recovery_identity
        env = {"INFRAOPS_ADAPTIVE_RECOVERY_MODE": "ENFORCED", "INFRAOPS_ADAPTIVE_RECOVERY_SITES": '{"Bernolakovo":"DISABLED","LEGACY":"SHADOW"}'}
        identity = adaptive_recovery_identity("Bernolakovo", "docker", "plex", "plex")
        self.assertEqual(identity["site"], "bernolakovo")
        self.assertEqual(adaptive_recovery_mode(identity["site"], env), "DISABLED")
        self.assertEqual(adaptive_recovery_mode("BERNOLAKOVO", env), "DISABLED")
        self.assertEqual(adaptive_recovery_mode("legacy", env), "SHADOW")
        for raw in ('{"Bernolakovo":"DISABLED","bernolakovo":"ENFORCED"}', '{"lab":"DISABLED","lab":"ENFORCED"}', 'invalid', '[]', ''):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                adaptive_recovery_mode("bernolakovo", {**env, "INFRAOPS_ADAPTIVE_RECOVERY_SITES": raw})

    def test_generated_runtime_site_override_parity(self):
        import runpy
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        runtime = {}
        for module in ("domain/recovery/identity", "application/services/recovery_settings"):
            exec(load(module), runtime)
        env = {"INFRAOPS_ADAPTIVE_RECOVERY_MODE": "ENFORCED", "INFRAOPS_ADAPTIVE_RECOVERY_SITES": '{"Bernolakovo":"DISABLED"}'}
        self.assertEqual(runtime["adaptive_recovery_mode"]("bernolakovo", env), "DISABLED")
        env["INFRAOPS_ADAPTIVE_RECOVERY_SITES"] = '{"lab":"DISABLED","LAB":"ENFORCED"}'
        with self.assertRaises(ValueError):
            runtime["adaptive_recovery_mode"]("lab", env)

    def test_disabled_mode_regression_compatibility(self):
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        self.assertEqual(adaptive_recovery_mode("malachov"), "DISABLED")
        applied = adaptive_apply_runtime_decision(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": "{}"}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], True, NOW)
        self.assertFalse(applied["block_dispatch"])
        self.assertFalse(applied["decision"]["applies_to_dispatch"])

    def test_generated_runtime_decision_parity(self):
        context = {"mode": "ENFORCED", "emergency_stop": False, "failed_attempt_blocked": True, "memory_status": "OK"}
        import runpy
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        runtime = {}
        for module in ("domain/contracts/observation_clock", "domain/recovery/decisions"):
            exec(load(module), runtime)
        for override in ({}, {"mode": "SHADOW"}, {"mode": "DISABLED"}, {"emergency_stop": True},
                         {"memory_status": "MEMORY_UNAVAILABLE"}, {"failed_attempt_blocked": False},
                         {"operator_feedback": "repair_unsuccessful"}):
            with self.subTest(override=override):
                case = {**context, **override}
                package = adaptive_recovery_decide(case, NOW)
                generated = runtime["adaptive_recovery_decide"](dict(case), NOW)
                self.assertEqual(package, generated)
                self.assertEqual(generated["authority"], "none")

    def test_incident_view_and_learning_stats_are_evidence_backed(self):
        self.record(1)
        view = __import__("resolver.adaptive_recovery", fromlist=["adaptive_incident_view"]).adaptive_incident_view(
            self.db, "inc-dns1-1", 1, "malachov", "dns1", "fp", digest("enroll-dns1"), NOW
        )
        stats = adaptive_learning_stats(self.db, NOW)
        self.assertEqual(view["section"], "Ako sa JARVIS rozhodol")
        self.assertEqual(view["memory_status"], "OK")
        self.assertEqual(stats["sample_size"], 1)
        self.assertFalse(stats["unknown_excluded_from_success"])
        self.assertEqual(stats["authority"], "none")

    def test_database_migration_with_existing_records(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS resolver_outcomes(incident TEXT)")
            conn.execute("INSERT INTO resolver_outcomes VALUES ('legacy')")
        adaptive_recovery_migrate(self.db, NOW + 1)
        self.record(3)
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM resolver_outcomes").fetchone()[0], 1)
            self.assertGreaterEqual(conn.execute("SELECT COUNT(*) FROM adaptive_incident_memory").fetchone()[0], 1)

    def test_expired_cooldown_handling(self):
        adaptive_cooldown_start(self.db, "malachov", "dns1", "fp", "op", digest("e"), "relapse", NOW)
        later = adaptive_cooldown_get(self.db, "malachov", "dns1", "fp", "op", digest("e"), NOW + 90000)
        self.assertFalse(later["active"])
        self.assertEqual(later["state"], "EXPIRED")

    def test_recovery_reservation_reconciliation(self):
        scheduled = adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        self.assertFalse(scheduled["reservation_held"])

    def test_authorization_denial_despite_ai_recommendation(self):
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "policy_denied": True, "stable_verified_count": 2, "existing_fast_path_ok": True}, NOW)
        self.assertEqual(decision["decision"], "ESCALATE_TO_OPERATOR")
        self.assertEqual(decision["authority"], "none")

    def test_failed_memory_persistence_after_escalation(self):
        missing = str(Path(self.tmp.name) / "no-dir" / "db")
        with self.assertRaises(Exception):
            adaptive_memory_record(missing, {"incident": "inc", "generation": 1, "site": "malachov", "device": "dns1", "fingerprint": "fp", "enrollment_digest": digest("e"), "outcome_state": "VERIFIED_FAILURE"}, NOW)

    def test_late_and_out_of_order_monitoring_events(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + 300}, NOW + 300)
        _observe_bound(self.db, "inc", 1, "m30", {"status": "healthy", "sample_time": NOW + 1800}, NOW + 1800)
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 1801)
        self.assertEqual(projected["state"], "VERIFIED_SUCCESS")

    def test_duplicate_execution_prevention(self):
        first = self.record(1)
        second = self.record(1)
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["id"], second["id"])

    def test_unverified_repair_incorrectly_reported_as_success(self):
        self.record(1, outcome="UNVERIFIED", verification="command_exit", stability=None)
        decision = adaptive_recovery_decide({"mode": "ENFORCED", "emergency_stop": False, "stable_verified_count": 0, "existing_fast_path_ok": True, "memory_status": "OK"}, NOW)
        self.assertNotEqual(decision["decision"], "REUSE_VERIFIED_RUNBOOK")

    def test_normal_resolution_cannot_bypass_blocked_fast_path(self):
        failed_attempt_record(self.db, "fp", "linux_service_start", digest("t"), digest("e"), "verification_failed", NOW)
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
            conn.execute("CREATE TABLE IF NOT EXISTS resolver_memory(id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
        blocked = recovery_strategy_with_negatives(self.db, "fp", "ubuntu", "dns1", "linux_service_start", digest("t"), digest("e"), NOW)
        self.assertTrue(blocked["failed_attempt_blocked"] or blocked.get("failed_attempt_unknown"))
        self.assertFalse(blocked["eligible_fast_path"])
        guard = adaptive_pre_dispatch_guard(
            self.db,
            {"id": "inc", "generation": 2, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})},
            {"kind": "ubuntu", "device": "dns1", "unit": "dns1"},
            {"emergency_stop": False, "auto_mode": "full"},
            NOW,
        )
        from resolver.adaptive_recovery import adaptive_runtime_context_from_case
        case = {"id": "inc", "generation": 2, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}
        target = {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}
        ctx = adaptive_runtime_context_from_case(case, target, {"emergency_stop": False, "auto_mode": "full"}, [], self.db, NOW)
        failed_attempt_record(self.db, "fp", ctx["action_id"], ctx["target_hash"], ctx["enrollment_digest"], "verification_failed", NOW)
        guard = adaptive_pre_dispatch_guard(
            self.db,
            {"id": "inc", "generation": 2, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})},
            {"kind": "ubuntu", "device": "dns1", "unit": "dns1"},
            {"emergency_stop": False, "auto_mode": "full"},
            NOW,
        )
        self.assertFalse(guard["allow"])

    def test_legacy_boolean_lookup_still_false_on_missing_table(self):
        empty = str(Path(self.tmp.name) / "legacy.db")
        sqlite3.connect(empty).close()
        self.assertFalse(failed_attempt_blocks(empty, "fp", "op", digest("t"), digest("e"), NOW))

    def test_metrics_have_no_high_cardinality_labels(self):
        text = render_adaptive_prometheus(adaptive_metrics_snapshot(self.db, NOW))
        self.assertNotIn("incident=", text)
        self.assertNotIn("fingerprint=", text)
        self.assertIn("infraops_adaptive_verified_recoveries", text)

    def test_slovak_relapse_explanation_uses_evidence(self):
        text = adaptive_slovak_explanation({"decision": "SUPPRESS_REPEATED_REPAIR"}, {"stability_minutes": 8})
        self.assertIn("8 minút", text)

    def test_secrets_are_rejected(self):
        with self.assertRaises(ValueError):
            adaptive_memory_record(self.db, {"incident": "inc", "generation": 9, "site": "malachov", "device": "dns1", "fingerprint": "fp", "enrollment_digest": digest("e"), "outcome_state": "UNVERIFIED", "symptoms": ["password=abc"]}, NOW)

    def test_connection_writer_persists(self):
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("BEGIN IMMEDIATE")
            adaptive_failed_attempt_record_on(conn, "fp", "linux_service_start", digest("t"), digest("e"), "escalated", NOW)
            conn.commit()
        finally:
            conn.close()
        self.assertTrue(adaptive_failed_attempt_lookup(self.db, "fp", "linux_service_start", digest("t"), digest("e"), NOW)["blocked"])


if __name__ == "__main__":
    unittest.main()
