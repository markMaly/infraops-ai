"""Generated-agent incident worker checks for dependency-aware recovery."""
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path


def _edge(ident, source, target, rel="DEPENDS_ON"):
    return {
        "id": ident, "source": source, "target": target, "rel_type": rel, "direction": "forward",
        "site": "malachov", "evidence_source": "operator", "discovered": time.time(),
        "last_verified": time.time(), "confidence": "CONFIRMED", "verification_status": "confirmed",
        "conditions": "{}", "criticality": "mandatory",
    }


class GeneratedRecoveryWorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / "generated.db")
        self.inbox = Path(self.tmp.name) / "inbox"
        self.inbox.mkdir()
        Path(self.database).touch()
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_AGENT_DATABASE"] = self.database
        os.environ["INFRAOPS_INCIDENTS_INBOX"] = str(self.inbox)
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENABLED"] = "1"
        os.environ.setdefault("OPENAI_MODEL", "gpt-4.1-mini")
        os.environ.setdefault("OPENAI_API_KEY", "test-key")
        with sqlite3.connect(self.database) as db:
            db.execute(
                "CREATE TABLE incidents (id TEXT PRIMARY KEY,event TEXT,state TEXT,created REAL,updated REAL,session TEXT,report TEXT,proposal TEXT)"
            )
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, load_agent_runtime, reset_runtime_caches
        runtime = Path(__file__).resolve().parents[1] / "build" / "v2381-runtime"
        if runtime.exists():
            for child in runtime.iterdir():
                if child.name in ("app.py", "executor.py"):
                    child.unlink()
        ensure_runtime_materialized(runtime)
        reset_runtime_caches()
        self.module = load_agent_runtime()
        self.module.DB = self.database
        self.module.INBOX = self.inbox
        self.module.resolver_init()
        self.dispatches = []
        self.module.device_rpc = self.rpc

    def rpc(self, request):
        if request.get("_ui") == "list":
            return list(self.dispatches)
        if request.get("_ui") in {"full_auto_service_start", "full_auto_docker_start"}:
            self.dispatches.append(request)
            return {"id": request.get("dispatch_id"), "status": "executed"}
        return {"device": request.get("device"), "unit": request.get("unit"), "exit_code": 0,
                "service": {"LoadState": "loaded", "ActiveState": "inactive"}}

    def publish(self, ident, labels):
        event = {
            "id": ident, "fingerprint": "fp-" + ident, "received": time.time(),
            "status": "firing", "labels": labels,
        }
        (self.inbox / (ident + ".json")).write_text(json.dumps([event]), encoding="utf-8")
        self.module.resolver_ingest()
        return self.module.resolver_case(ident)

    def tick(self, ident, emergency_stop=False):
        with sqlite3.connect(self.database) as db:
            db.execute("UPDATE resolver_cases SET next_at=0 WHERE id=?", (ident,))
            row = db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            settings = {**self.module.RESOLVER_DEFAULTS, "auto_mode": "full", "emergency_stop": emergency_stop}
            if row is None:
                db.execute("INSERT INTO resolver_settings VALUES (1,?)", (json.dumps(settings),))
            else:
                db.execute("UPDATE resolver_settings SET data=? WHERE id=1", (json.dumps(settings),))
            db.commit()
        self.module.resolver_tick()
        return self.module.resolver_case(ident)

    def test_generated_worker_suppresses_plex_when_nas_is_down(self):
        now = time.time()
        target = {
            "instance": "plex:9100", "device": "plex", "kind": "ubuntu", "unit": "plex.service",
            "dns_server": "", "probe_domain": "", "expected_address": "",
        }
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([target])
        self.module.adaptive_recovery_migrate(self.database, now)
        self.module.dependency_graph_persist(self.database, {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
            ],
            "edges": [_edge("plex-qnap", "plex", "qnap", "STORED_ON")],
        }, now)
        self.module.dependency_health_project(self.database, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        case = self.publish("plex-a", {
            "alertname": "InfraOps Linux service stopped", "site": "malachov",
            "instance": "plex:9100", "infraops_action": "recover_linux_service",
        })
        self.assertIsNotNone(case)
        self.assertEqual(case["phase"], "diagnosing")
        held = self.tick("plex-a")
        self.assertEqual(held["phase"], "escalated", held)
        self.assertIsNone(held["operation"])
        self.assertEqual(self.dispatches, [])
        with sqlite3.connect(self.database) as db:
            decision = db.execute(
                "SELECT decision FROM adaptive_decisions WHERE incident=?", ("plex-a",)
            ).fetchone()
        self.assertIsNotNone(decision)
        self.assertEqual(decision[0], "INVESTIGATE_UPSTREAM")
        graph = self.module.dependency_graph_load(self.database, time.time())
        self.assertTrue(any(edge["source"] == "plex" and edge["target"] == "qnap" for edge in graph["edges"]))

    def prepare_graph(self, nodes, edges, failures, observed=None):
        now = time.time()
        self.module.adaptive_recovery_migrate(self.database, now)
        self.module.dependency_graph_persist(self.database, {"nodes": nodes, "edges": edges}, now)
        assets = {node["id"] for node in nodes} if observed is None else set(observed)
        self.module.dependency_health_project(self.database, [{
            "asset": asset, "site": "malachov", "status": "FAILED" if asset in failures else "HEALTHY",
            "source": "monitoring", "sample_time": now, "freshness": "FRESH",
        } for asset in assets], now)

    def enroll(self, device):
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([{
            "instance": device + ":9100", "device": device, "kind": "ubuntu", "unit": device + ".service",
            "dns_server": "", "probe_domain": "", "expected_address": "",
        }])

    def decide(self, ident, device):
        self.enroll(device)
        case = self.publish(ident, {
            "alertname": "InfraOps Linux service stopped", "site": "malachov",
            "instance": device + ":9100", "infraops_action": "recover_linux_service",
        })
        self.assertEqual(case["phase"], "diagnosing")
        held = self.tick(ident)
        with sqlite3.connect(self.database) as db:
            row = db.execute("SELECT decision FROM adaptive_decisions WHERE incident=?", (ident,)).fetchone()
        return held, None if row is None else row[0]

    def test_generated_worker_covers_failover_unknown_and_site_identity(self):
        node = lambda ident, kind="HOST": {"id": ident, "node_type": kind, "site": "malachov", "label": ident}
        self.prepare_graph(
            [node("loki", "CONTAINER"), node("docker-host")],
            [_edge("loki-host", "loki", "docker-host", "HOSTED_ON")],
            {"docker-host"},
        )
        held, decision = self.decide("docker-b", "loki")
        self.assertEqual((held["phase"], decision, self.dispatches), ("escalated", "INVESTIGATE_UPSTREAM", []))

        self.prepare_graph(
            [node("app", "APPLICATION"), node("starlink", "INTERNET_PROVIDER"), node("lte", "INTERNET_PROVIDER")],
            [
                {**_edge("app-star", "app", "starlink"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
                {**_edge("app-lte", "app", "lte"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
            ],
            {"starlink"},
        )
        held, decision = self.decide("wan-d", "app")
        self.assertEqual(decision, "DIAGNOSE_FIRST", held)
        self.assertNotEqual(held["phase"], "escalated")
        self.assertEqual(self.dispatches, [])

        self.prepare_graph(
            [node("app", "APPLICATION"), node("dns1", "DNS_SERVER")],
            [_edge("app-dns", "app", "dns1", "REQUIRES_DNS")],
            set(),
            observed={"app"},
        )
        held, decision = self.decide("dns-h", "app")
        self.assertEqual(held["phase"], "escalated", held)
        self.assertEqual(decision, "WAIT_FOR_EVIDENCE")
        self.assertEqual(self.dispatches, [])
        health = self.module.dependency_health_snapshot(self.database, time.time())
        self.assertNotIn("dns1", health.get("health") or {})
        reevaluation = self.module.adaptive_dependency_reevaluation(
            self.database,
            {"id": "dns-h", "generation": 1, "fingerprint": "fp-dns-h", "event": json.dumps({"labels": {"site": "malachov"}})},
            {"kind": "ubuntu", "device": "app", "unit": "app.service"},
            time.time(),
        )
        self.assertEqual(reevaluation["state"], "UNKNOWN")
        self.assertNotEqual(reevaluation.get("reason"), "upstream_healthy")

        self.prepare_graph(
            [
                {"id": "malachov:nuc", "node_type": "HOST", "site": "malachov", "label": "nuc"},
                {"id": "bernolakovo:nuc", "node_type": "HOST", "site": "bernolakovo", "label": "nuc"},
            ],
            [],
            set(),
        )
        graph = self.module.dependency_graph_load(self.database, time.time())
        self.assertEqual({node["id"] for node in graph["nodes"] if node["label"] == "nuc"}, {"malachov:nuc", "bernolakovo:nuc"})

    def test_generated_worker_covers_switch_wan_dns_database_and_restore(self):
        node = lambda ident, kind="HOST": {"id": ident, "node_type": kind, "site": "malachov", "label": ident}
        self.prepare_graph(
            [node("ap", "ACCESS_POINT"), node("switch", "SWITCH")],
            [_edge("ap-switch", "ap", "switch", "REQUIRES_NETWORK")],
            {"switch"},
        )
        held, decision = self.decide("ap-c", "ap")
        self.assertEqual((held["phase"], decision, list(self.dispatches)), ("escalated", "INVESTIGATE_UPSTREAM", []))

        self.prepare_graph(
            [node("app", "APPLICATION"), node("starlink", "INTERNET_PROVIDER"), node("lte", "INTERNET_PROVIDER")],
            [
                {**_edge("app-star", "app", "starlink"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
                {**_edge("app-lte", "app", "lte"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
            ],
            {"starlink", "lte"},
        )
        held, decision = self.decide("wan-e", "app")
        self.assertEqual((held["phase"], decision, list(self.dispatches)), ("escalated", "INVESTIGATE_UPSTREAM", []))

        self.prepare_graph(
            [node("app", "APPLICATION"), node("dns1", "DNS_SERVER"), node("dns2", "DNS_SERVER")],
            [
                {**_edge("app-dns1", "app", "dns1", "REQUIRES_DNS"), "group_id": "dns", "group_op": "ANY_OF", "criticality": "redundant"},
                {**_edge("app-dns2", "app", "dns2", "REQUIRES_DNS"), "group_id": "dns", "group_op": "ANY_OF", "criticality": "redundant"},
            ],
            {"dns1"},
        )
        held, decision = self.decide("dns-f", "app")
        self.assertEqual(decision, "DIAGNOSE_FIRST", held)
        self.assertEqual(self.dispatches, [])

        self.prepare_graph(
            [node("billing", "APPLICATION"), node("database", "DATABASE")],
            [_edge("billing-db", "billing", "database", "REQUIRES_DATABASE")],
            {"database"},
        )
        held, decision = self.decide("db-g", "billing")
        self.assertEqual((held["phase"], decision, list(self.dispatches)), ("escalated", "INVESTIGATE_UPSTREAM", []))

        self.prepare_graph(
            [node("plex", "APPLICATION"), node("qnap", "STORAGE")],
            [_edge("plex-qnap", "plex", "qnap", "STORED_ON")],
            set(),
        )
        held, decision = self.decide("plex-j", "plex")
        self.assertEqual(decision, "DIAGNOSE_FIRST", held)
        self.assertEqual(self.dispatches, [])
        self.prepare_graph(
            [node("plex", "APPLICATION"), node("qnap", "STORAGE")],
            [_edge("plex-qnap", "plex", "qnap", "STORED_ON")],
            {"qnap"},
        )
        held, decision = self.decide("plex-j-relapse", "plex")
        self.assertEqual((held["phase"], decision, list(self.dispatches)), ("escalated", "INVESTIGATE_UPSTREAM", []))

    def test_generated_worker_cycles_concurrency_rejection_and_emergency_stop(self):
        node = lambda ident, kind="HOST": {"id": ident, "node_type": kind, "site": "malachov", "label": ident}
        self.prepare_graph(
            [node("alpha"), node("beta")],
            [_edge("alpha-beta", "alpha", "beta"), _edge("beta-alpha", "beta", "alpha")],
            {"beta"},
        )
        held, decision = self.decide("cycle-a", "alpha")
        self.assertEqual(held["phase"], "escalated", held)
        self.assertEqual(decision, "INVESTIGATE_UPSTREAM")
        self.assertEqual(self.dispatches, [])

        self.prepare_graph(
            [node("app-one", "APPLICATION"), node("app-two", "APPLICATION"), node("db", "DATABASE")],
            [_edge("one-db", "app-one", "db", "REQUIRES_DATABASE"), _edge("two-db", "app-two", "db", "REQUIRES_DATABASE")],
            {"db"},
        )
        self.enroll("app-one")
        first = self.publish("conc-1", {
            "alertname": "InfraOps Linux service stopped", "site": "malachov",
            "instance": "app-one:9100", "infraops_action": "recover_linux_service",
        })
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([
            {"instance": "app-one:9100", "device": "app-one", "kind": "ubuntu", "unit": "app-one.service", "dns_server": "", "probe_domain": "", "expected_address": ""},
            {"instance": "app-two:9100", "device": "app-two", "kind": "ubuntu", "unit": "app-two.service", "dns_server": "", "probe_domain": "", "expected_address": ""},
        ])
        second = self.publish("conc-2", {
            "alertname": "InfraOps Linux service stopped", "site": "malachov",
            "instance": "app-two:9100", "infraops_action": "recover_linux_service",
        })
        self.assertEqual(first["phase"], "diagnosing")
        self.assertEqual(second["phase"], "diagnosing")
        held_one = self.tick("conc-1")
        held_two = self.tick("conc-2")
        self.assertEqual(held_one["phase"], "escalated", held_one)
        self.assertEqual(held_two["phase"], "escalated", held_two)
        self.assertEqual(self.dispatches, [])

        now = time.time()
        self.module.dependency_graph_persist(self.database, {
            "nodes": [node("plex", "APPLICATION"), node("qnap", "STORAGE")],
            "edges": [_edge("plex-qnap", "plex", "qnap", "STORED_ON")],
        }, now)
        before = self.module.dependency_graph_load(self.database, now)["digest"]
        self.module.dependency_graph_persist(self.database, {
            "nodes": [node("plex", "APPLICATION"), node("qnap", "STORAGE")],
            "edges": [],
        }, now + 1)
        after = self.module.dependency_graph_load(self.database, now + 1)["digest"]
        self.assertNotEqual(before, after)
        self.module.dependency_health_project(self.database, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now + 1, "freshness": "FRESH", "graph_revision": before,
        }], now + 1)
        held, decision = self.decide("stale-rev", "plex")
        self.assertNotEqual(decision, "REUSE_VERIFIED_RECOVERY")
        self.assertEqual(self.dispatches, [])

        self.module.dependency_graph_persist(self.database, {
            "nodes": [node("plex", "APPLICATION"), node("qnap", "STORAGE")],
            "edges": [_edge("plex-qnap-confirmed", "plex", "qnap", "STORED_ON")],
        }, now + 2)
        self.module.dependency_health_project(self.database, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now + 2, "freshness": "FRESH",
        }], now + 2)
        held, decision = self.decide("confirmed-edge", "plex")
        self.assertEqual((held["phase"], decision), ("escalated", "INVESTIGATE_UPSTREAM"), held)
        graph = self.module.dependency_graph_load(self.database, now + 3)
        edge_id = next(edge["id"] for edge in graph["edges"] if edge.get("source") == "plex" and edge.get("target") == "qnap")
        self.module.dependency_correct(self.database, edge_id, "reject", now + 4)
        graph = self.module.dependency_graph_load(self.database, now + 4)
        self.assertFalse(any(
            edge.get("source") == "plex" and edge.get("target") == "qnap" and edge.get("confidence") == "CONFIRMED"
            for edge in graph["edges"]
        ))
        self.module.dependency_health_project(self.database, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now + 4, "freshness": "FRESH",
        }], now + 4)
        held, decision = self.decide("reject-edge", "plex")
        self.assertNotEqual(decision, "INVESTIGATE_UPSTREAM", held)
        self.assertNotEqual(decision, "WAIT_FOR_EVIDENCE", held)
        self.assertNotEqual(held["phase"], "escalated", held)

        self.prepare_graph(
            [node("dns-box", "DNS_SERVER")],
            [],
            set(),
        )
        self.enroll("dns-box")
        case = self.publish("estop-1", {
            "alertname": "InfraOps Linux service stopped", "site": "malachov",
            "instance": "dns-box:9100", "infraops_action": "recover_linux_service",
        })
        self.assertEqual(case["phase"], "diagnosing")
        stopped = self.tick("estop-1", emergency_stop=True)
        self.assertEqual(self.dispatches, [])
        self.assertNotEqual(stopped["phase"], "verification_review")
        self.assertIsNone(stopped.get("operation"))

    def test_generated_worker_aj_decisions_follow_the_event_bus(self):
        """A–J decisions come from the materialized agent after the recovery bus drains."""
        self.assertTrue(callable(self.module.attach_recovery_event_bus))
        self.assertTrue(callable(self.module.drain_recovery_event_bus))
        bus = self.module.attach_recovery_event_bus(self.database)
        self.assertIsNotNone(bus)
        self.addCleanup(bus.request_shutdown)
        node = lambda ident, kind="HOST": {"id": ident, "node_type": kind, "site": "malachov", "label": ident}
        scenarios = (
            ("plex-a", "plex", [node("plex", "APPLICATION"), node("qnap", "STORAGE")], [_edge("plex-qnap", "plex", "qnap", "STORED_ON")], {"qnap"}, None, "INVESTIGATE_UPSTREAM", "escalated"),
            ("docker-b", "loki", [node("loki", "CONTAINER"), node("docker-host")], [_edge("loki-host", "loki", "docker-host", "HOSTED_ON")], {"docker-host"}, None, "INVESTIGATE_UPSTREAM", "escalated"),
            ("ap-c", "ap", [node("ap", "ACCESS_POINT"), node("switch", "SWITCH")], [_edge("ap-switch", "ap", "switch", "REQUIRES_NETWORK")], {"switch"}, None, "INVESTIGATE_UPSTREAM", "escalated"),
            ("wan-d", "app", [node("app", "APPLICATION"), node("starlink", "INTERNET_PROVIDER"), node("lte", "INTERNET_PROVIDER")], [
                {**_edge("app-star", "app", "starlink"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
                {**_edge("app-lte", "app", "lte"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
            ], {"starlink"}, None, "DIAGNOSE_FIRST", None),
            ("wan-e", "app", [node("app", "APPLICATION"), node("starlink", "INTERNET_PROVIDER"), node("lte", "INTERNET_PROVIDER")], [
                {**_edge("app-star", "app", "starlink"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
                {**_edge("app-lte", "app", "lte"), "group_id": "wan", "group_op": "ANY_OF", "criticality": "redundant"},
            ], {"starlink", "lte"}, None, "INVESTIGATE_UPSTREAM", "escalated"),
            ("dns-f", "app", [node("app", "APPLICATION"), node("dns1", "DNS_SERVER"), node("dns2", "DNS_SERVER")], [
                {**_edge("app-dns1", "app", "dns1", "REQUIRES_DNS"), "group_id": "dns", "group_op": "ANY_OF", "criticality": "redundant"},
                {**_edge("app-dns2", "app", "dns2", "REQUIRES_DNS"), "group_id": "dns", "group_op": "ANY_OF", "criticality": "redundant"},
            ], {"dns1"}, None, "DIAGNOSE_FIRST", None),
            ("db-g", "billing", [node("billing", "APPLICATION"), node("database", "DATABASE")], [_edge("billing-db", "billing", "database", "REQUIRES_DATABASE")], {"database"}, None, "INVESTIGATE_UPSTREAM", "escalated"),
            ("dns-h", "app", [node("app", "APPLICATION"), node("dns1", "DNS_SERVER")], [_edge("app-dns", "app", "dns1", "REQUIRES_DNS")], set(), {"app"}, "WAIT_FOR_EVIDENCE", "escalated"),
            ("plex-i", "plex", [node("plex", "APPLICATION"), node("qnap", "STORAGE")], [_edge("plex-qnap", "plex", "qnap", "STORED_ON")], set(), None, "DIAGNOSE_FIRST", None),
            ("plex-j", "plex", [node("plex", "APPLICATION"), node("qnap", "STORAGE")], [_edge("plex-qnap", "plex", "qnap", "STORED_ON")], {"qnap"}, None, "INVESTIGATE_UPSTREAM", "escalated"),
        )
        drain = self.module.drain_recovery_event_bus
        deliveries = []

        def observe_drain(database):
            result = drain(database)
            deliveries.append(result)
            return result

        self.addCleanup(setattr, self.module, "drain_recovery_event_bus", drain)
        self.module.drain_recovery_event_bus = observe_drain
        for ident, device, nodes, edges, failures, observed, decision, phase in scenarios:
            with self.subTest(ident=ident):
                now = time.time()
                with sqlite3.connect(self.database) as db:
                    db.execute("DELETE FROM di_health")
                    db.commit()
                self.enroll(device)
                self.module.adaptive_recovery_migrate(self.database, now)
                self.module.dependency_graph_persist(self.database, {"nodes": nodes, "edges": edges}, now)
                case = self.publish(ident, {
                    "alertname": "InfraOps Linux service stopped", "site": "malachov",
                    "instance": device + ":9100", "infraops_action": "recover_linux_service",
                })
                self.assertEqual(case["phase"], "diagnosing")
                assets = {item["id"] for item in nodes} if observed is None else set(observed)
                projected = self.module.dependency_health_project(self.database, [{
                    "asset": asset, "site": "malachov", "status": "FAILED" if asset in failures else "HEALTHY",
                    "source": "monitoring", "sample_time": now, "freshness": "FRESH",
                } for asset in assets], now)
                published = projected.get("lifecycle_events") or []
                self.assertTrue(published, projected)
                self.assertTrue(all(item.get("published") for item in published), published)
                deliveries.clear()
                held = self.tick(ident)
                self.assertTrue(deliveries, "resolver tick did not drain the recovery bus")
                drained = deliveries[0]
                self.assertGreaterEqual((drained.get("drained") or {}).get("delivered", 0), 1, drained)
                self.assertFalse(drained.get("execution_authorization"))
                with sqlite3.connect(self.database) as db:
                    row = db.execute("SELECT decision FROM adaptive_decisions WHERE incident=?", (ident,)).fetchone()
                    events = db.execute("SELECT count(*) FROM infra_events WHERE type='dependency.health_changed'").fetchone()[0]
                self.assertGreaterEqual(events, 1)
                self.assertIsNotNone(row)
                self.assertEqual(row[0], decision, held)
                if phase is not None:
                    self.assertEqual(held["phase"], phase, held)
                else:
                    self.assertNotEqual(held["phase"], "escalated", held)
                self.assertEqual(self.dispatches, [])
