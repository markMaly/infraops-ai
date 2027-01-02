#!/usr/bin/env python3
"""Mock Grafana / Prometheus / MikroTik HTTP services for V2.38.1 live inventory (FIX-117)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import urlparse


class _Handler(BaseHTTPRequestHandler):
    routes: dict[str, Callable[[], tuple[int, dict | list]]] = {}

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        fn = self.routes.get(path)
        if fn is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b'{"error":"not_found"}')
            return
        code, payload = fn()
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _grafana_routes() -> dict[str, Callable[[], tuple[int, dict | list]]]:
    return {
        "/api/v1/provisioning/alert-rules": lambda: (
            200,
            [
                {
                    "uid": "rule-fixture",
                    "title": "FixtureAlert",
                    "folderUID": "folder",
                    "isPaused": False,
                    "data": [{"datasourceUid": "prom-fixture"}],
                }
            ],
        ),
        "/api/datasources": lambda: (
            200,
            [
                {
                    "uid": "prom-fixture",
                    "name": "Prometheus Fixture",
                    "type": "prometheus",
                    "isDefault": True,
                }
            ],
        ),
        "/api/health": lambda: (200, {"database": "ok", "version": "11.0.0", "commit": "fixture"}),
    }


def _prometheus_routes() -> dict[str, Callable[[], tuple[int, dict | list]]]:
    return {
        "/api/v1/targets": lambda: (
            200,
            {
                "status": "success",
                "data": {
                    "activeTargets": [
                        {
                            "labels": {
                                "job": "fixture-job",
                                "instance": "fixture:9100",
                                "host": "fixture-host",
                                "site": "lab",
                                "service": "node",
                            },
                            "scrapePool": "fixture",
                            "scrapeUrl": "http://fixture:9100/metrics",
                        }
                    ]
                },
            },
        ),
    }


def _mikrotik_routes() -> dict[str, Callable[[], tuple[int, dict | list]]]:
    # Minimal RouterOS-like REST identity endpoint for HTTP simulation.
    return {
        "/rest/system/identity": lambda: (200, {"name": "CCR2004-Fixture"}),
        "/system/identity": lambda: (200, {"name": "CCR2004-Fixture"}),
    }


def start_mock_stack() -> dict:
    """Start Grafana, Prometheus, and MikroTik mock HTTP servers on ephemeral ports."""

    def _start(routes: dict) -> tuple[ThreadingHTTPServer, str]:
        handler = type("H", (_Handler,), {"routes": routes})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        host, port = server.server_address[:2]
        return server, f"http://{host}:{port}"

    grafana, grafana_url = _start(_grafana_routes())
    prometheus, prom_url = _start(_prometheus_routes())
    mikrotik, mt_url = _start(_mikrotik_routes())
    return {
        "servers": (grafana, prometheus, mikrotik),
        "grafana_url": grafana_url,
        "prometheus_url": prom_url,
        "mikrotik_url": mt_url,
    }


def stop_mock_stack(stack: dict) -> None:
    for server in stack.get("servers") or ():
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass


def run_live_inventory_collection(
    *,
    database: str,
    grafana_url: str,
    prometheus_url: str,
    mikrotik_url: str,
    grafana_token: str = "fixture-token",
) -> dict:
    """Load remount runtime, patch collectors to mocks, persist inventory sync rows."""
    import os
    import time
    import urllib.error
    import urllib.request
    from pathlib import Path

    os.environ["INFRAOPS_AGENT_DATABASE"] = database
    from resolver.bootstrap.runtime_loader import load_agent_runtime, reset_runtime_caches

    reset_runtime_caches()
    mod = load_agent_runtime(materialize_if_missing=False)
    # Point DB used by infra_* helpers.
    if hasattr(mod, "DB"):
        mod.DB = database

    token_path = Path(database).resolve().parent / "grafana-secrets" / "token"
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text(grafana_token + "\n", encoding="utf-8")

    def grafana_get(path, params=None):
        from urllib.parse import urlencode

        url = grafana_url + path + (("?" + urlencode(params)) if params else "")
        req = urllib.request.Request(
            url,
            headers={"Authorization": "Bearer " + grafana_token, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())

    def net_read(enrolled, command):
        # Simulate RouterOS identity print via HTTP mock.
        try:
            with urllib.request.urlopen(mikrotik_url + "/rest/system/identity", timeout=5) as resp:
                payload = json.loads(resp.read().decode())
            name = payload.get("name") or "fixture"
            return {
                "exit_code": 0,
                "truncated": False,
                "stdout": f"name: {name}\n",
            }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return {"exit_code": 1, "truncated": False, "stdout": ""}

    mod.grafana_get = grafana_get
    # ALLOY_METRICS_V220 = (prometheus_base, ...)
    if hasattr(mod, "ALLOY_METRICS_V220"):
        alloy = list(mod.ALLOY_METRICS_V220)
        alloy[0] = prometheus_url
        mod.ALLOY_METRICS_V220 = tuple(alloy)
    if hasattr(mod, "net_read"):
        mod.net_read = net_read
    # Ensure at least one enrolled device for routeros inventory.
    if hasattr(mod, "ALL_DEVICES") and isinstance(mod.ALL_DEVICES, dict):
        if not mod.ALL_DEVICES:
            mod.ALL_DEVICES = {"CCR2004-Fixture": "192.168.7.1"}

    before = time.time()
    results = {}
    for source, fetch in (
        ("grafana", mod.infra_grafana),
        ("prometheus", mod.infra_prometheus),
        ("routeros_enrollment", mod.infra_routeros),
    ):
        snapshot = fetch()
        mod.infra_save(source, snapshot)
        results[source] = {
            "entities": len(snapshot) if isinstance(snapshot, dict) else 0,
            "ok": isinstance(snapshot, dict) and len(snapshot) > 0,
        }
    after = time.time()

    import sqlite3

    with sqlite3.connect(database) as db:
        rows = {
            source: {"checked": checked, "success": bool(success)}
            for source, checked, success in db.execute(
                "SELECT source, checked, success FROM infra_sync_v221"
            )
        }
    freshness = {
        source: {
            **rows.get(source, {}),
            "fresh": bool(
                rows.get(source)
                and rows[source]["success"]
                and before - 1 <= float(rows[source]["checked"]) <= after + 1
            ),
        }
        for source in ("grafana", "prometheus", "routeros_enrollment")
    }
    return {
        "ok": all(v["ok"] for v in results.values()) and all(v["fresh"] for v in freshness.values()),
        "results": results,
        "freshness": freshness,
        "grafana_url": grafana_url,
        "prometheus_url": prometheus_url,
        "mikrotik_url": mikrotik_url,
    }


if __name__ == "__main__":
    import tempfile
    from pathlib import Path

    stack = start_mock_stack()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "history.db")
            # Minimal schema for infra_save.
            import sqlite3

            with sqlite3.connect(db) as conn:
                conn.executescript(
                    """
                    CREATE TABLE infra_inventory_v221 (
                      source TEXT NOT NULL, entity TEXT NOT NULL, data TEXT NOT NULL,
                      seen REAL NOT NULL, present INTEGER NOT NULL,
                      PRIMARY KEY(source, entity)
                    );
                    CREATE TABLE infra_changes_v221 (
                      source TEXT NOT NULL, entity TEXT NOT NULL, observed REAL NOT NULL,
                      change TEXT NOT NULL, data TEXT NOT NULL
                    );
                    CREATE TABLE infra_sync_v221 (
                      source TEXT PRIMARY KEY, checked REAL NOT NULL, success INTEGER NOT NULL
                    );
                    """
                )
            out = run_live_inventory_collection(
                database=db,
                grafana_url=stack["grafana_url"],
                prometheus_url=stack["prometheus_url"],
                mikrotik_url=stack["mikrotik_url"],
            )
            print(json.dumps(out, indent=2))
            raise SystemExit(0 if out["ok"] else 1)
    finally:
        stop_mock_stack(stack)
