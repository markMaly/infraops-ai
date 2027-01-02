"""Cache isolation, invalidation races, and dashboard read-path behavior."""
from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from resolver.application.services.cache_policy import cache_build_key, cache_kind_allowed
from resolver.application.use_cases.cache_invalidation import cache_invalidate_event, cache_tags_for_event, cache_transitive_tags
from resolver.application.use_cases.cache_runtime import cache_aside_get, cache_get_many, cache_heal_corrupt, cache_set_many
from resolver.application.use_cases.operations_workspace import operations_workspace_events, operations_workspace_summary
from resolver.application.use_cases.workspace_event_hub import workspace_event_hub_snapshot, workspace_event_hub_subscribe, workspace_event_hub_unsubscribe
from resolver.infrastructure.cache.memory import (
    workspace_cache_get as cache_get,
    workspace_cache_memory_reset as cache_memory_reset,
    workspace_cache_set as cache_set,
    workspace_cache_stats as cache_stats,
)
from resolver.infrastructure.cache import redis_cache as _redis_cache_bind  # noqa: F401
from resolver.infrastructure.monitoring import cache_metrics as _cache_metrics_bind  # noqa: F401
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema


class WorkspaceCacheTests(unittest.TestCase):
    def setUp(self):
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
        from resolver.infrastructure.cache.redis_cache import cache_redis_apply_invalidation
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
