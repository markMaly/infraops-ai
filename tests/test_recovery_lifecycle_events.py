"""Recovery lifecycle events travel through the existing Event Bus."""
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver.adaptive_recovery import adaptive_recovery_migrate
from resolver.application.use_cases.recovery_lifecycle import (
    bind_recovery_event_bus,
    consume_recovery_lifecycle_event,
    drain_recovery_event_bus,
    register_recovery_lifecycle_consumer,
)
from resolver.dependency_intelligence import (
    dependency_candidate_decide,
    dependency_graph_load,
    dependency_graph_persist,
    dependency_health_project,
    dependency_learn_from_history,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


class RecoveryLifecycleEventTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "agent.db")
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        os.environ.setdefault("OPENAI_MODEL", "gpt-4.1-mini")
        os.environ.setdefault("OPENAI_API_KEY", "test-key")
        os.environ["INFRAOPS_AGENT_DATABASE"] = self.db
        adaptive_recovery_migrate(self.db, time.time())
        self.bus = SqliteEventBus(
            self.db, auto_recover_on_start=False, lease_seconds=30,
            policy_context=BusPolicyContext.fail_closed_default(), worker_id="lifecycle",
        )
        self.addCleanup(self.bus.request_shutdown)
        bind_recovery_event_bus(self.db, self.bus)
        register_recovery_lifecycle_consumer(self.db, self.bus)

    def _graph(self):
        now = time.time()
        dependency_graph_persist(self.db, {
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
        }, now)
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS resolver_cases (id TEXT, generation INTEGER, fingerprint TEXT, event TEXT, phase TEXT, updated REAL, grafana TEXT, operation TEXT)"
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(resolver_cases)")}
            event = json.dumps({"labels": {"site": "malachov", "device": "plex", "instance": "plex:9100"}})
            if "event" in columns:
                conn.execute(
                    "INSERT INTO resolver_cases (id, generation, fingerprint, event, phase, updated, grafana) VALUES (?,?,?,?,?,?,?)",
                    ("plex-1", 1, "fp-plex", event, "diagnosing", now, "firing"),
                )
            else:
                conn.execute(
                    "INSERT INTO incidents (id, event, state, created, updated) VALUES (?,?,?,?,?)",
                    ("plex-1", event, "firing", now, now),
                )
                conn.execute(
                    """INSERT INTO resolver_cases
                       (id, fingerprint, phase, generation, attempts, operation, next_at, started, attempt_at, grafana, last_received, detail)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                    ("plex-1", "fp-plex", "diagnosing", 1, 0, None, now, now, None, "firing", now, "fixture"),
                )

    def test_nas_failure_publishes_health_and_suppresses_dependent_repair(self):
        self._graph()
        now = time.time()
        dependency_health_project(self.db, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        drained = drain_recovery_event_bus(self.db)
        self.assertGreaterEqual((drained.get("drained") or {}).get("delivered", 0), 1)
        with sqlite3.connect(self.db) as conn:
            row = conn.execute("SELECT decision FROM adaptive_decisions WHERE incident='plex-1'").fetchone()
            events = conn.execute("SELECT type FROM infra_events WHERE type='dependency.health_changed'").fetchall()
        self.assertTrue(events)
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "INVESTIGATE_UPSTREAM")
        replay = consume_recovery_lifecycle_event(self.db, {
            "type": "dependency.health_changed",
            "subject": "qnap",
            "payload": {"asset": "qnap", "site": "malachov", "status": "FAILED", "physical_writes": False},
        })
        self.assertFalse(replay["physical_writes"])
        self.assertFalse(replay["execution_authorized"])
        self.assertEqual(replay["decisions"][0]["decision"], "INVESTIGATE_UPSTREAM")
        self.assertTrue(replay["decisions"][0]["block_dispatch"])

    def test_nas_restore_reevaluates_without_authorizing_execution(self):
        self._graph()
        now = time.time()
        dependency_health_project(self.db, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        drain_recovery_event_bus(self.db)
        dependency_health_project(self.db, [
            {"asset": "qnap", "site": "malachov", "status": "HEALTHY", "source": "nas_health", "sample_time": now + 1, "freshness": "FRESH"},
            {"asset": "plex", "site": "malachov", "status": "FAILED", "source": "app_health", "sample_time": now + 1, "freshness": "FRESH"},
        ], now + 1)
        drain_recovery_event_bus(self.db)
        with sqlite3.connect(self.db) as conn:
            row = conn.execute("SELECT decision, payload FROM adaptive_decisions WHERE incident='plex-1'").fetchone()
        self.assertIsNotNone(row)
        self.assertNotEqual(row[0], "INVESTIGATE_UPSTREAM")
        payload = json.loads(row[1])
        self.assertNotEqual(payload.get("authority"), "write")

    def test_operator_reject_publishes_and_learning_does_not_immediately_recreate(self):
        from resolver.adaptive_recovery import adaptive_memory_record
        now = time.time()
        for index in range(5):
            adaptive_memory_record(self.db, {
                "incident": "qnap-%s" % index, "generation": 1, "site": "malachov", "device": "qnap", "service": "qnap",
                "fingerprint": "fp-qnap", "enrollment_digest": "a" * 64,
                "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": now + index,
            }, now + 10)
            adaptive_memory_record(self.db, {
                "incident": "plex-%s" % index, "generation": 1, "site": "malachov", "device": "plex", "service": "plex",
                "fingerprint": "fp-plex", "enrollment_digest": "b" * 64,
                "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": now + index + 0.5,
            }, now + 10)
        learned = dependency_learn_from_history(self.db, now + 10)
        candidate = next(row for row in learned["candidates"] if row["source"] == "plex" and row["target"] == "qnap")
        dependency_candidate_decide(self.db, candidate["id"], "reject", now + 11)
        drain_recovery_event_bus(self.db)
        again = dependency_learn_from_history(self.db, now + 12)
        self.assertFalse(any(row["id"] == candidate["id"] for row in again["candidates"]))
        with sqlite3.connect(self.db) as conn:
            rejected = conn.execute("SELECT count(*) FROM infra_events WHERE type='dependency.rejected'").fetchone()[0]
        self.assertGreaterEqual(rejected, 1)
        graph = dependency_graph_load(self.db, now + 12)
        self.assertFalse(any(edge.get("source") == "plex" and edge.get("target") == "qnap" and edge.get("confidence") == "CONFIRMED" for edge in graph.get("edges") or []))

    def test_failed_publication_does_not_keep_the_business_write(self):
        # The bus and the recovery database are the same file. A publication
        # failure must roll the health write back with the event.
        original = self.bus.publish

        def publish(event, **kwargs):
            kwargs["_fail_after_append"] = True
            return original(event, **kwargs)

        self.bus.publish = publish  # type: ignore[method-assign]
        now = time.time()
        projected = dependency_health_project(self.db, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        published = (projected.get("lifecycle_events") or [{}])[0]
        self.assertFalse(published.get("published"), published)
        with sqlite3.connect(self.db) as conn:
            health = conn.execute("SELECT count(*) FROM di_health WHERE asset='qnap'").fetchone()[0]
            events = conn.execute("SELECT count(*) FROM bus_outbox").fetchone()[0]
        self.assertEqual(health, 0)
        self.assertEqual(events, 0)

    def test_generated_runtime_constructs_its_own_event_bus(self):
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, load_agent_runtime, reset_runtime_caches
        runtime = Path(__file__).resolve().parents[1] / "build" / "v2381-runtime"
        if runtime.exists():
            for child in runtime.iterdir():
                if child.name in ("app.py", "executor.py"):
                    child.unlink()
        ensure_runtime_materialized(runtime)
        reset_runtime_caches()
        module = load_agent_runtime()
        self.assertTrue(callable(module.SqliteEventBus))
        self._graph()
        attached = module.attach_recovery_event_bus(self.db)
        self.assertIsNotNone(attached)
        self.addCleanup(attached.request_shutdown)
        now = time.time()
        module.adaptive_recovery_migrate(self.db, now)
        module.dependency_health_project(self.db, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        drained = module.drain_recovery_event_bus(self.db)
        self.assertGreaterEqual((drained.get("drained") or {}).get("delivered", 0), 1, drained)
        self.assertFalse(drained.get("execution_authorization"))
        with sqlite3.connect(self.db) as conn:
            decision = conn.execute("SELECT decision FROM adaptive_decisions WHERE incident='plex-1'").fetchone()
            events = conn.execute("SELECT count(*) FROM bus_outbox").fetchone()[0]
        self.assertEqual(decision[0], "INVESTIGATE_UPSTREAM")
        self.assertGreaterEqual(events, 1)

    def test_generated_runtime_drains_published_health_change(self):
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, load_agent_runtime, reset_runtime_caches
        runtime = Path(__file__).resolve().parents[1] / "build" / "v2381-runtime"
        if runtime.exists():
            for child in runtime.iterdir():
                if child.name in ("app.py", "executor.py"):
                    child.unlink()
        ensure_runtime_materialized(runtime)
        reset_runtime_caches()
        module = load_agent_runtime()
        self.assertTrue(callable(module.dependency_health_changed_event))
        self.assertTrue(callable(module.run_event_bus_tick))
        self._graph()
        now = time.time()
        module.adaptive_recovery_migrate(self.db, now)
        dependency_health_project(self.db, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        tick = module.run_event_bus_tick(event_bus=self.bus, publish=False, drain=True)
        self.assertGreaterEqual((tick.get("drained") or {}).get("delivered", 0), 1)
        self.assertFalse(tick.get("execution_authorization"))
        with sqlite3.connect(self.db) as conn:
            decision = conn.execute("SELECT decision FROM adaptive_decisions WHERE incident='plex-1'").fetchone()
        self.assertEqual(decision[0], "INVESTIGATE_UPSTREAM")
