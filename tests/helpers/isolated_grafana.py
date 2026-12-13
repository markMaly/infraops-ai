"""Isolated Grafana-compatible HTTP mock for UX-19 acceptance (no live NUC)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse


class IsolatedGrafanaState:
    def __init__(self) -> None:
        self.health_ok = True
        self.auth_required = True
        self.token = "test-grafana-token-ux19"
        self.rules: dict[str, Any] = {"status": "success", "data": {"groups": []}}
        self.silences: list[dict[str, Any]] = []
        self.hits: list[str] = []
        self.force_disconnect = False

    def set_firing(self, alerts: list[dict[str, Any]], *, group: str = "ux19") -> None:
        rules = []
        by_name: dict[str, list] = {}
        for alert in alerts:
            name = str((alert.get("labels") or {}).get("alertname") or alert.get("name") or "Alert")
            by_name.setdefault(name, []).append(alert)
        for name, items in by_name.items():
            rules.append({"name": name, "state": "firing", "health": "ok", "alerts": items})
        self.rules = {"status": "success", "data": {"groups": [{"name": group, "rules": rules}]}}


def start_isolated_grafana(state: IsolatedGrafanaState | None = None) -> tuple[IsolatedGrafanaState, ThreadingHTTPServer, str]:
    state = state or IsolatedGrafanaState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return

        def _auth(self) -> bool:
            if not state.auth_required:
                return True
            auth = self.headers.get("Authorization") or ""
            return auth == f"Bearer {state.token}"

        def do_GET(self) -> None:  # noqa: N802
            if state.force_disconnect:
                self.close_connection = True
                return
            path = urlparse(self.path).path
            state.hits.append(path)
            if not self._auth():
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"message":"unauthorized"}')
                return
            if path == "/api/health":
                if not state.health_ok:
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'{"database":"fail"}')
                    return
                body = {"database": "ok", "version": "isolated-ux19", "commit": "test"}
            elif path == "/api/prometheus/grafana/api/v1/rules":
                body = state.rules
            elif path == "/api/alertmanager/grafana/api/v2/silences":
                body = state.silences
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"message":"not found"}')
                return
            raw = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    base = f"http://{host}:{port}"

    def _stop() -> None:
        server.shutdown()
        server.server_close()

    server.graceful_stop = _stop  # type: ignore[attr-defined]
    return state, server, base
