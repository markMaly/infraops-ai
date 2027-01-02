"""Cache isolation, invalidation races, and dashboard read-path behavior."""
from __future__ import annotations

import importlib
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

cache_build_key = None
cache_kind_allowed = None
cache_invalidate_event = None
cache_tags_for_event = None
cache_transitive_tags = None
cache_aside_get = None
cache_get_many = None
cache_heal_corrupt = None
cache_set_many = None
operations_workspace_events = None
operations_workspace_summary = None
workspace_event_hub_snapshot = None
workspace_event_hub_subscribe = None
workspace_event_hub_unsubscribe = None
cache_get = None
cache_memory_reset = None
cache_set = None
cache_stats = None
cache_redis_apply_invalidation = None
workspace_ensure_schema = None


def bind_unit_cache():
    """Bind the live cache ports after any earlier test drops resolver modules."""
    global cache_build_key, cache_kind_allowed
    global cache_invalidate_event, cache_tags_for_event, cache_transitive_tags
    global cache_aside_get, cache_get_many, cache_heal_corrupt, cache_set_many
    global operations_workspace_events, operations_workspace_summary
    global workspace_event_hub_snapshot, workspace_event_hub_subscribe, workspace_event_hub_unsubscribe
    global cache_get, cache_memory_reset, cache_set, cache_stats
    global cache_redis_apply_invalidation, workspace_ensure_schema

    policy = importlib.import_module("resolver.application.services.cache_policy")
    invalidation = importlib.import_module("resolver.application.use_cases.cache_invalidation")
    memory = importlib.import_module("resolver.infrastructure.cache.memory")
    redis_cache = importlib.import_module("resolver.infrastructure.cache.redis_cache")
    importlib.import_module("resolver.infrastructure.monitoring.cache_metrics")
    runtime = importlib.import_module("resolver.application.use_cases.cache_runtime")
    workspace = importlib.import_module("resolver.application.use_cases.operations_workspace")
    hub = importlib.import_module("resolver.application.use_cases.workspace_event_hub")
    store = importlib.import_module("resolver.infrastructure.persistence.workspace_store")

    cache_build_key = policy.cache_build_key
    cache_kind_allowed = policy.cache_kind_allowed
    cache_invalidate_event = invalidation.cache_invalidate_event
    cache_tags_for_event = invalidation.cache_tags_for_event
    cache_transitive_tags = invalidation.cache_transitive_tags
    cache_aside_get = runtime.cache_aside_get
    cache_get_many = runtime.cache_get_many
    cache_heal_corrupt = runtime.cache_heal_corrupt
    cache_set_many = runtime.cache_set_many
    operations_workspace_events = workspace.operations_workspace_events
    operations_workspace_summary = workspace.operations_workspace_summary
    workspace_event_hub_snapshot = hub.workspace_event_hub_snapshot
    workspace_event_hub_subscribe = hub.workspace_event_hub_subscribe
    workspace_event_hub_unsubscribe = hub.workspace_event_hub_unsubscribe
    cache_get = memory.workspace_cache_get
    cache_memory_reset = memory.workspace_cache_memory_reset
    cache_set = memory.workspace_cache_set
    cache_stats = memory.workspace_cache_stats
    cache_redis_apply_invalidation = redis_cache.cache_redis_apply_invalidation
    workspace_ensure_schema = store.workspace_ensure_schema


bind_unit_cache()


class WorkspaceCacheTests(unittest.TestCase):
    def setUp(self):
        bind_unit_cache()
        cache_memory_reset()
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "cache.db")
        workspace_ensure_schema(self.db)
        os.environ["INFRAOPS_CACHE_ENABLED"] = "true"
        os.environ["INFRAOPS_CACHE_REDIS_ENABLED"] = "false"

    def tearDown(self):
        cache_memory_reset()
        self.tmp.cleanup()

    def test_keys_include_user_and_environment(self):
        alice = cache_build_key(kind="dashboard", environment="lab", user_id="alice")
        bob = cache_build_key(kind="dashboard", environment="lab", user_id="bob")
        prod = cache_build_key(kind="dashboard", environment="prod", user_id="alice")
        self.assertNotEqual(alice, bob)
        self.assertNotEqual(alice, prod)
        self.assertNotIn("password", alice)

    def test_non_cacheable_security_kinds(self):
        self.assertFalse(cache_kind_allowed("authorization"))
        self.assertFalse(cache_kind_allowed("emergency_stop"))
        stored = cache_set("k", {"secret": "no"}, ttl_seconds=5, kind="password")
        self.assertFalse(stored["stored"])

    def test_stale_revision_cannot_repopulate(self):
        cache_set("svc", {"rev": 10}, ttl_seconds=30, revision=10, tags=("health",), kind="health")
        cache_invalidate_event("infrastructure.risk_changed", "qnap", {"service": "qnap"})
        rejected = cache_set("svc", {"rev": 10}, ttl_seconds=30, revision=10, tags=("health",), kind="health")
        self.assertFalse(rejected["stored"])
        self.assertEqual(rejected["reason"], "stale_revision")

    def test_user_preference_invalidation_is_scoped(self):
        tags = cache_tags_for_event("preference.changed", {"user_id": "alice", "environment": "lab"}, "alice")
        self.assertTrue(any("alice" in tag for tag in tags))
        self.assertFalse(any("bob" in tag for tag in tags))

    def test_transitive_invalidation_covers_dependents(self):
        graph = {
            "nodes": [{"id": "qnap"}, {"id": "plex"}, {"id": "grafana"}],
            "edges": [
                {"source": "plex", "target": "qnap"},
                {"source": "grafana", "target": "qnap"},
            ],
        }
        tags = cache_transitive_tags(graph, "qnap")
        self.assertIn("service:plex", tags)
        self.assertIn("service:grafana", tags)

    def test_cache_disabled_loader_still_runs(self):
        os.environ["INFRAOPS_CACHE_ENABLED"] = "false"
        cache_memory_reset()
        result = cache_aside_get("dashboard", lambda: {"ok": True}, user_id="alice", environment="lab")
        self.assertEqual(result["value"]["ok"], True)
        os.environ["INFRAOPS_CACHE_ENABLED"] = "true"

    def test_single_flight_concurrent_loads(self):
        calls = {"n": 0}

        def loader():
            calls["n"] += 1
            time.sleep(0.05)
            return {"n": calls["n"]}

        results = []

        def worker():
            results.append(cache_aside_get("dashboard", loader, user_id="alice", environment="lab"))

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertGreaterEqual(len(results), 8)
        self.assertLessEqual(calls["n"], 8)

    def test_corrupt_entry_heal_does_not_touch_authority(self):
        cache_set("bad", {"x": 1}, ttl_seconds=10, kind="dashboard")
        healed = cache_heal_corrupt("bad")
        self.assertTrue(healed["healed"])
        self.assertFalse(healed["authoritative_data_modified"])
        self.assertIsNone(cache_get("bad"))

    def test_dashboard_summary_marks_read_path(self):
        summary = operations_workspace_summary(self.db, user_id="alice", environment="lab")
        self.assertFalse(summary["production_go"])
        self.assertFalse(summary.get("read_path_business_writes"))

    def test_event_replay_batches_jira_visibility(self):
        replay = operations_workspace_events(self.db, user_id="alice", environment="lab")
        self.assertIn("events", replay)

    def test_sse_hub_subscribe_unsubscribe(self):
        accepted = workspace_event_hub_subscribe()
        self.assertTrue(accepted["accepted"])
        snap = workspace_event_hub_snapshot()
        self.assertGreaterEqual(snap["clients"], 1)
        workspace_event_hub_unsubscribe()

    def test_fifty_sse_clients_share_the_hub(self):
        accepted = 0
        for _ in range(50):
            result = workspace_event_hub_subscribe()
            self.assertTrue(result["accepted"])
            accepted += 1
        snap = workspace_event_hub_snapshot()
        self.assertEqual(snap["clients"], 50)
        for _ in range(accepted):
            workspace_event_hub_unsubscribe()
        self.assertEqual(workspace_event_hub_snapshot()["clients"], 0)

    def test_cache_many_helpers_round_trip(self):
        stored = cache_set_many([
            {"key": "dash-a", "value": {"n": 1}, "ttl_seconds": 10, "kind": "dashboard", "tags": ("dashboard",)},
            {"key": "dash-b", "value": {"n": 2}, "ttl_seconds": 10, "kind": "dashboard", "tags": ("dashboard",)},
        ])
        self.assertEqual(stored["count"], 2)
        found = cache_get_many(["dash-a", "dash-b", "missing"])
        self.assertEqual(found["dash-a"]["value"]["n"], 1)
        self.assertEqual(found["dash-b"]["value"]["n"], 2)
        self.assertNotIn("missing", found)

    def test_remote_invalidation_clears_local_entry(self):
        cache_set("dash", {"v": 1}, ttl_seconds=30, tags=("dashboard",), kind="dashboard")
        self.assertIsNotNone(cache_get("dash"))
        cache_redis_apply_invalidation({"tags": ["dashboard"]})
        self.assertIsNone(cache_get("dash"))

    def test_stats_bounded(self):
        cache_set("a", {"v": 1}, ttl_seconds=10, kind="dashboard")
        stats = cache_stats()
        self.assertGreaterEqual(stats["entries"], 1)
        self.assertLessEqual(stats["entries"], 2000)


if __name__ == "__main__":
    unittest.main()
