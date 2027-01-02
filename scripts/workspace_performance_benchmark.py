#!/usr/bin/env python3
"""Identical workspace, Jira, credential, and Event Bus workload measurements."""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path


def _percentile(values, pct):
    ordered = sorted(values)
    if not ordered:
        return None
    index = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[index]


def _summary(samples):
    return {
        "samples": len(samples),
        "min_s": min(samples),
        "median_s": statistics.median(samples),
        "p95_s": _percentile(samples, 95),
        "p99_s": _percentile(samples, 99),
        "max_s": max(samples),
    }


class _SqlCounter:
    def __init__(self):
        self.count = 0
        self._original = sqlite3.connect

    def install(self):
        counter = self

        def connect(*args, **kwargs):
            conn = counter._original(*args, **kwargs)
            conn.set_trace_callback(lambda _sql: setattr(counter, "count", counter.count + 1))
            return conn

        sqlite3.connect = connect

    def restore(self):
        sqlite3.connect = self._original


def _issue(index, updated="2026-12-30T10:00:00.000+0000", status="Open"):
    return {
        "key": "OPS-%d" % index,
        "fields": {
            "summary": "DNS %d" % index,
            "status": {"name": status},
            "labels": ["dns"],
            "components": [{"name": "dns"}],
            "updated": updated,
            "created": "2026-12-01T10:00:00.000+0000",
            "issuetype": {"name": "Incident"},
            "priority": {"name": "High"},
        },
    }


class _Pages:
    def __init__(self, issues):
        self.issues = list(issues)

    def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
        start = int(next_page_token or 0) * max_results
        chunk = self.issues[start:start + max_results]
        last = start + max_results >= len(self.issues)
        return {"issues": chunk, "isLast": last, "nextPageToken": None if last else str(int(next_page_token or 0) + 1)}


def _seed_incidents(database, count):
    conn = sqlite3.connect(database)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)"
        )
        now = time.time()
        conn.executemany(
            "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
            [
                (
                    "inc-%d" % index,
                    json.dumps({"labels": {"alertname": "DNS", "service": "dns", "severity": "high", "site": "lab", "environment": "lab"}}),
                    "firing",
                    now - index,
                    now,
                    "s",
                    None,
                    None,
                )
                for index in range(count)
            ],
        )
        conn.commit()
    finally:
        conn.close()


def _seed_graph(database, assets, edges):
    from resolver.infrastructure.persistence.dependency_graph import dependency_graph_persist

    nodes = [
        {"id": "asset-%d" % index, "node_type": "SERVICE", "site": "lab", "label": "asset-%d" % index, "status": "observed"}
        for index in range(assets)
    ]
    edge_rows = []
    for index in range(edges):
        source = "asset-%d" % (index % assets)
        target = "asset-%d" % ((index * 7 + 1) % assets)
        if source == target:
            target = "asset-%d" % ((index + 1) % assets)
        edge_rows.append({
            "id": "edge-%d" % index,
            "source": source,
            "target": target,
            "rel_type": "DEPENDS_ON",
            "direction": "forward",
            "site": "lab",
            "evidence_source": "benchmark",
            "discovered": 1.0,
            "last_verified": 1.0,
            "confidence": "CONFIRMED",
            "verification_status": "verified",
            "conditions": "",
            "criticality": "required",
            "group_id": None,
            "group_op": None,
        })
    dependency_graph_persist(database, {"nodes": nodes, "edges": edge_rows})


def _measure(fn, repeats):
    samples = []
    sql_counts = []
    peaks = []
    for _ in range(repeats):
        counter = _SqlCounter()
        counter.install()
        tracemalloc.start()
        started = time.perf_counter()
        try:
            fn()
        finally:
            elapsed = time.perf_counter() - started
            _current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            counter.restore()
        samples.append(elapsed)
        sql_counts.append(counter.count)
        peaks.append(peak)
    result = _summary(samples)
    result["sql_statements_median"] = statistics.median(sql_counts)
    result["memory_peak_bytes_median"] = statistics.median(peaks)
    return result


def run(repeats, issue_counts, asset_count, edge_count, incident_count):
    os.environ.setdefault("INFRAOPS_JIRA_ENABLED", "1")
    from resolver.application.use_cases.credential_manager import credential_manager_add, credential_manager_list, credential_manager_resolve_secret
    from resolver.application.use_cases.dependency_analysis import dependency_map_view, dependency_refresh
    from resolver.application.use_cases.jira_history import jira_history_sync
    from resolver.application.use_cases.operations_workspace import operations_workspace_summary
    from resolver.application.use_cases.recurring_problems import recurring_problem_detect
    from resolver.application.use_cases.workspace_events import workspace_consume_pending, workspace_event_snapshot, workspace_publish_event
    from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema
    from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401
    from resolver.infrastructure.persistence import integration_management_store as _integration_store_bind  # noqa: F401
    from resolver.infrastructure.persistence import dependency_graph as _dependency_graph_bind  # noqa: F401
    from resolver.infrastructure.adapters import dependency_observations as _dependency_observations_bind  # noqa: F401
    from cryptography.fernet import Fernet

    os.environ.setdefault("INFRAOPS_CREDENTIAL_KEY", Fernet.generate_key().decode("ascii"))
    report = {"repeats": repeats, "datasets": {}}
    for issue_count in issue_counts:
        tmp = tempfile.TemporaryDirectory()
        database = str(Path(tmp.name) / "bench.db")
        workspace_ensure_schema(database)
        _seed_incidents(database, incident_count if issue_count == issue_counts[-1] else min(incident_count, max(100, issue_count)))
        if issue_count == issue_counts[-1]:
            _seed_graph(database, asset_count, edge_count)
        credential_manager_add(
            database,
            {"id": "bench", "display_name": "bench", "credential_type": "api_token", "secret_provider": "encrypted_local", "allowed_integrations": ["jira"]},
            actor="alice",
            role="admin",
            secret="synthetic-token",
            source="cli",
        )
        issues = [_issue(index) for index in range(1, issue_count + 1)]
        pages = max(1, (issue_count + 49) // 50)
        dataset = {}
        dataset["workspace_initial_load"] = _measure(lambda: operations_workspace_summary(database, user_id="alice", environment="lab"), repeats)
        dataset["workspace_snapshot"] = _measure(lambda: dependency_map_view(database), repeats)
        dataset["event_publication"] = _measure(
            lambda: workspace_publish_event(database, "dashboard.configured", "alice", {"revision": time.time_ns()}),
            repeats,
        )
        def _consume():
            workspace_publish_event(database, "capabilities.changed", "bench", {"n": time.time_ns()})
            return workspace_consume_pending(database)

        dataset["event_consumption"] = _measure(_consume, repeats)
        dataset["jira_issue_indexing"] = _measure(lambda: jira_history_sync(database, _Pages(issues), "OPS", max_pages=pages), 1 if issue_count >= 10000 else repeats)
        changed = list(issues)
        changed[0] = _issue(1, updated="2026-12-31T10:00:00.000+0000", status="Done")
        dataset["jira_incremental_sync"] = _measure(lambda: jira_history_sync(database, _Pages(changed[:50]), "OPS", max_pages=1), repeats)
        dataset["recurring_problem_detection"] = _measure(lambda: recurring_problem_detect(database), repeats)
        dataset["credential_lookup"] = _measure(lambda: credential_manager_list(database, actor="alice", role="admin"), repeats)
        dataset["credential_validation"] = _measure(lambda: credential_manager_resolve_secret(database, "bench"), repeats)
        dataset["dependency_graph_refresh"] = _measure(lambda: dependency_refresh(database, observations=[]), repeats)
        dataset["resolver_processing"] = _measure(lambda: operations_workspace_summary(database, user_id="alice", environment="lab"), repeats)

        def _sse():
            workspace_publish_event(database, "preference.changed", "alice", {"n": time.time_ns()})
            return workspace_event_snapshot(database, after_sequence=0, limit=20)

        dataset["sse_delivery"] = _measure(_sse, repeats)
        report["datasets"][str(issue_count)] = dataset
        tmp.cleanup()
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--issues", default="100,1000,10000")
    parser.add_argument("--assets", type=int, default=1000)
    parser.add_argument("--edges", type=int, default=5000)
    parser.add_argument("--incidents", type=int, default=10000)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    issue_counts = [int(item) for item in args.issues.split(",") if item]
    report = run(args.repeats, issue_counts, args.assets, args.edges, args.incidents)
    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    main()
