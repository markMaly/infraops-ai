"""Hermetic authenticated HTTP shim for Grafana Alertmanager → inbox hooks.

Simulates the **out-of-repo** contact-point / infraops-webhook receiver for
autonomous E2E on PR #19. Does **not** add an admin-app webhook route.

Contract (mirrors in-runtime POST /grafana-webhook):
  Authorization: Bearer <INFRAOPS_GRAFANA_WEBHOOK_TOKEN>
  Optional HMAC: X-InfraOps-Webhook-Timestamp + X-InfraOps-Webhook-Signature
  → authorize_grafana_webhook_request → accept_grafana_webhook → inbox
  → existing resolver_ingest / incident_worker

Never uses JARVIS session cookies or INFRAOPS_INTEGRATION_ADMIN_TOKEN.
Never opens SQLite. No parallel incident DB.
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from resolver.grafana_incident_hooks import (
    WEBHOOK_MAX_BYTES,
    WEBHOOK_PATH,
    WEBHOOK_PATH_ALIASES,
    accept_grafana_webhook,
    authorize_grafana_webhook_request,
)

# Stable path — same as generated V2.38 runtime.
HERMETIC_WEBHOOK_PATH = WEBHOOK_PATH
DEFAULT_TOKEN = "test-grafana-webhook-token-ux19-32chars"


class HermeticWebhookState:
    def __init__(
        self,
        *,
        inbox: str | Path,
        token: str | None = None,
    ) -> None:
        self.inbox = Path(inbox)
        self.token = token or os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_TOKEN") or DEFAULT_TOKEN
        self.hits: list[dict[str, Any]] = []
        self.batches: list[str] = []
        self.auth_failures = 0
        self.last_latency_ms: float | None = None


def start_hermetic_webhook_receiver(
    inbox: str | Path,
    *,
    token: str | None = None,
    state: HermeticWebhookState | None = None,
) -> tuple[HermeticWebhookState, ThreadingHTTPServer, str]:
    """Start loopback receiver that only writes AutoResolver inbox batches."""
    state = state or HermeticWebhookState(inbox=inbox, token=token)
    state.inbox.mkdir(parents=True, exist_ok=True)
    prev_token = os.environ.get("INFRAOPS_GRAFANA_WEBHOOK_TOKEN")
    os.environ["INFRAOPS_GRAFANA_WEBHOOK_TOKEN"] = state.token

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return

        def do_POST(self) -> None:  # noqa: N802
            started = time.perf_counter()
            path = urlparse(self.path).path
            hit: dict[str, Any] = {"path": path, "ok": False}
            if path not in WEBHOOK_PATH_ALIASES:
                hit["status"] = 404
                state.hits.append(hit)
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"error":"not_found"}')
                return
            if self.headers.get("Transfer-Encoding") is not None:
                hit["status"] = 400
                state.hits.append(hit)
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"transfer_encoding_forbidden"}')
                return
            lengths = self.headers.get_all("Content-Length") or []
            if len(lengths) != 1 or not str(lengths[0]).isdigit():
                hit["status"] = 400
                state.hits.append(hit)
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"content_length_required"}')
                return
            length = int(lengths[0])
            hit["bytes"] = length
            if not 0 <= length <= WEBHOOK_MAX_BYTES:
                hit["status"] = 400
                state.hits.append(hit)
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"payload_size"}')
                return
            raw = self.rfile.read(length) if length > 0 else b"{}"
            auth_vals = self.headers.get_all("Authorization") or []
            if not authorize_grafana_webhook_request(
                authorization_values=auth_vals,
                raw_body=raw,
                timestamp_header=self.headers.get("X-InfraOps-Webhook-Timestamp"),
                signature_header=self.headers.get("X-InfraOps-Webhook-Signature"),
                cookie_header=self.headers.get("Cookie"),
            ):
                state.auth_failures += 1
                hit["status"] = 401
                state.hits.append(hit)
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                hit["status"] = 400
                state.hits.append(hit)
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'{"error":"invalid_json"}')
                return
            try:
                result = accept_grafana_webhook(payload, inbox=state.inbox)
                code = int(result.get("status") or 202)
                hit["ok"] = bool(result.get("ok"))
                hit["status"] = code
                hit["events"] = result.get("accepted")
                state.last_latency_ms = (time.perf_counter() - started) * 1000.0
                hit["latency_ms"] = state.last_latency_ms
                if result.get("inbox_batch"):
                    batch_path = state.inbox / str(result["inbox_batch"])
                    state.batches.append(str(batch_path))
                    hit["batch"] = result["inbox_batch"]
                state.hits.append(hit)
                if code == 204:
                    self.send_response(204)
                    self.end_headers()
                    return
                body = json.dumps({**result, "latency_ms": state.last_latency_ms}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except ValueError as exc:
                hit["status"] = 400
                hit["error"] = str(exc)
                state.hits.append(hit)
                body = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                body = b'{"ok":true,"role":"hermetic_grafana_webhook_receiver"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    base = f"http://{host}:{port}"

    def _stop() -> None:
        server.shutdown()
        server.server_close()
        if prev_token is None:
            os.environ.pop("INFRAOPS_GRAFANA_WEBHOOK_TOKEN", None)
        else:
            os.environ["INFRAOPS_GRAFANA_WEBHOOK_TOKEN"] = prev_token

    server.graceful_stop = _stop  # type: ignore[attr-defined]
    return state, server, base
