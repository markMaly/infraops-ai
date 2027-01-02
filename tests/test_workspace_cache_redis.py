"""Real Redis L2, multi-worker invalidation, and outage timings."""
from __future__ import annotations

import os
import subprocess
import time
import unittest

from resolver.application.use_cases.cache_runtime import cache_aside_get
from resolver.infrastructure.cache.memory import workspace_cache_get as cache_get
from resolver.infrastructure.cache.memory import workspace_cache_memory_reset as cache_memory_reset
from resolver.infrastructure.cache.memory import workspace_cache_set as cache_set
from resolver.infrastructure.cache.redis_cache import (
    cache_redis_connect,
    cache_redis_get,
    cache_redis_publish_invalidation,
    cache_redis_reset,
    cache_redis_set,
    cache_redis_start_listener,
)


REDIS_URL = os.environ.get("INFRAOPS_CACHE_REDIS_URL") or "redis://127.0.0.1:6379/15"


def _redis_ready():
    try:
        import redis
        client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=0.2, socket_timeout=0.2)
        return bool(client.ping())
    except Exception:
        return False


@unittest.skipUnless(_redis_ready(), "local Redis is required for live multi-worker cache tests")
class WorkspaceCacheRedisTests(unittest.TestCase):
    def setUp(self):
        cache_memory_reset()
        cache_redis_reset()
        os.environ["INFRAOPS_CACHE_ENABLED"] = "true"
        os.environ["INFRAOPS_CACHE_REDIS_ENABLED"] = "true"
        os.environ["INFRAOPS_CACHE_REDIS_URL"] = REDIS_URL
        client = cache_redis_connect()
        self.assertIsNotNone(client)
        client.flushdb()

    def tearDown(self):
        cache_memory_reset()
        cache_redis_reset()
        os.environ["INFRAOPS_CACHE_REDIS_ENABLED"] = "false"
        if not _redis_ready():
            subprocess.run(["redis-server", "--daemonize", "yes", "--port", "6379", "--save", "", "--appendonly", "no"], check=False)

    def test_redis_round_trip_and_aside_survives(self):
        stored = cache_redis_set("dash", {"ok": True}, ttl_seconds=10, revision=1, tags=("dashboard",), kind="dashboard")
        self.assertTrue(stored["stored"])
        hit = cache_redis_get("dash", min_revision=1)
        self.assertEqual(hit["value"]["ok"], True)
        result = cache_aside_get("dashboard", lambda: {"ok": True, "source": "loader"}, user_id="alice", environment="lab")
        self.assertTrue(result["value"]["ok"])

    def test_multi_worker_invalidation_clears_peer_l1(self):
        cache_set("peer", {"v": 1}, ttl_seconds=30, tags=("dashboard",), kind="dashboard")
        self.assertIsNotNone(cache_get("peer"))
        started = cache_redis_start_listener()
        self.assertTrue(started["started"])
        published = cache_redis_publish_invalidation({"tags": ["dashboard"]})
        self.assertTrue(published)
        deadline = time.time() + 2
        while time.time() < deadline and cache_get("peer") is not None:
            time.sleep(0.05)
        self.assertIsNone(cache_get("peer"))

    def test_redis_outage_falls_back_to_loader_with_timing(self):
        cache_redis_reset()
        subprocess.run(["redis-cli", "-n", "15", "SHUTDOWN", "NOSAVE"], check=False, capture_output=True)
        started = time.perf_counter()
        result = cache_aside_get("dashboard", lambda: {"ok": True, "authority": "sqlite"}, user_id="alice", environment="lab")
        elapsed_ms = (time.perf_counter() - started) * 1000
        self.assertEqual(result["value"]["authority"], "sqlite")
        self.assertLess(elapsed_ms, 2000)
        self.outage_ms = elapsed_ms
        subprocess.run(["redis-server", "--daemonize", "yes", "--port", "6379", "--save", "", "--appendonly", "no"], check=False)
        deadline = time.time() + 3
        while time.time() < deadline and not _redis_ready():
            time.sleep(0.05)
        self.assertTrue(_redis_ready())


if __name__ == "__main__":
    unittest.main()
