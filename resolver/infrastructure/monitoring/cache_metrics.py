"""Prometheus text for cache, SSE, and workspace performance. No high-cardinality labels."""
from resolver.infrastructure.cache.memory import workspace_cache_stats as cache_stats
from resolver.infrastructure.cache.redis_cache import cache_redis_stats

_WORKSPACE_CACHE_COUNTERS = {
    "sqlite_connections_total": 0,
    "event_delivery_duration_seconds": 0.0,
    "sse_connected_clients": 0,
    "jira_unchanged_issues_total": 0,
    "cache_invalidation_failures_total": 0,
    "cache_stale_write_rejections_total": 0,
    "cache_revision_mismatches_total": 0,
    "cache_invalidation_batches_total": 0,
    "cache_invalidation_coalesced_total": 0,
    "cache_reconciliation_total": 0,
    "queries_avoided_total": 0,
}


def cache_metric_add(name, amount=1):
    if name not in _WORKSPACE_CACHE_COUNTERS:
        return
    _WORKSPACE_CACHE_COUNTERS[name] = _WORKSPACE_CACHE_COUNTERS[name] + amount


def cache_metric_set(name, value):
    if name in _WORKSPACE_CACHE_COUNTERS:
        _WORKSPACE_CACHE_COUNTERS[name] = value


def cache_metrics_snapshot():
    stats = cache_stats()
    redis = cache_redis_stats()
    return {**stats, "redis": redis, **_WORKSPACE_CACHE_COUNTERS}


def cache_metrics_text():
    snap = cache_metrics_snapshot()
    lines = [
        "# HELP infraops_cache_hits_total Cache hits.",
        "# TYPE infraops_cache_hits_total counter",
        "infraops_cache_hits_total %s" % snap["hits"],
        "# HELP infraops_cache_misses_total Cache misses.",
        "# TYPE infraops_cache_misses_total counter",
        "infraops_cache_misses_total %s" % snap["misses"],
        "# HELP infraops_cache_evictions_total Cache evictions.",
        "# TYPE infraops_cache_evictions_total counter",
        "infraops_cache_evictions_total %s" % snap["evictions"],
        "# HELP infraops_cache_invalidations_total Cache invalidations.",
        "# TYPE infraops_cache_invalidations_total counter",
        "infraops_cache_invalidations_total %s" % snap["invalidations"],
        "# HELP infraops_cache_entries Current L1 entries.",
        "# TYPE infraops_cache_entries gauge",
        "infraops_cache_entries %s" % snap["entries"],
        "# HELP infraops_cache_memory_bytes Current L1 memory.",
        "# TYPE infraops_cache_memory_bytes gauge",
        "infraops_cache_memory_bytes %s" % snap["memory_bytes"],
        "# HELP infraops_redis_available Redis L2 availability.",
        "# TYPE infraops_redis_available gauge",
        "infraops_redis_available %s" % (1 if snap["redis"].get("available") else 0),
        "# HELP infraops_redis_errors_total Redis operation errors.",
        "# TYPE infraops_redis_errors_total counter",
        "infraops_redis_errors_total %s" % snap["redis"].get("errors", 0),
        "# HELP infraops_sse_connected_clients Connected SSE clients.",
        "# TYPE infraops_sse_connected_clients gauge",
        "infraops_sse_connected_clients %s" % snap["sse_connected_clients"],
        "# HELP infraops_jira_unchanged_issues_total Unchanged Jira issues skipped.",
        "# TYPE infraops_jira_unchanged_issues_total counter",
        "infraops_jira_unchanged_issues_total %s" % snap["jira_unchanged_issues_total"],
        "# HELP infraops_cache_stale_write_rejections_total Rejected stale cache writes.",
        "# TYPE infraops_cache_stale_write_rejections_total counter",
        "infraops_cache_stale_write_rejections_total %s" % snap["stale_write_rejections"],
    ]
    return "\n".join(lines) + "\n"


from resolver.application.ports.cache import bind_cache

bind_cache(
    cache_metric_add=cache_metric_add,
    cache_metric_set=cache_metric_set,
    cache_metrics_snapshot=cache_metrics_snapshot,
    cache_metrics_text=cache_metrics_text,
)
