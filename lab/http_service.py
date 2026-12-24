#!/usr/bin/env python3
"""Disposable lab HTTP service with optional Redis dependency and Loki push."""
from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("INFRAOPS_LAB_BIND", "0.0.0.0")
PORT = int(os.environ.get("INFRAOPS_LAB_PORT", "8080"))
SERVICE_ID = os.environ.get("INFRAOPS_LAB_SERVICE_ID", "http-a")
REDIS_HOST = os.environ.get("INFRAOPS_LAB_REDIS_HOST", "").strip()
REDIS_PORT = int(os.environ.get("INFRAOPS_LAB_REDIS_PORT", "6379"))
LOKI_URL = os.environ.get("INFRAOPS_LAB_LOKI_URL", "").rstrip("/")
STARTED = time.time()


def redis_ready() -> bool:
    if not REDIS_HOST:
        return True
    try:
        with socket.create_connection((REDIS_HOST, REDIS_PORT), timeout=1.0) as sock:
            sock.sendall(b"*1\r\n$4\r\nPING\r\n")
            sock.settimeout(1.0)
            data = sock.recv(16)
        return data.startswith(b"+PONG")
    except OSError:
        return False


def snapshot() -> dict:
    redis_ok = redis_ready()
    healthy = redis_ok
    return {
        "service_id": SERVICE_ID,
        "healthy": healthy,
        "redis_required": bool(REDIS_HOST),
        "redis_ready": redis_ok,
        "uptime_seconds": round(time.time() - STARTED, 3),
        "acceptance_scope": "isolated_lab",
        "production_go": False,
    }


def push_loki(message: str) -> None:
    if not LOKI_URL:
        return
    payload = {
        "streams": [
            {
                "stream": {"job": "lab-http", "service": SERVICE_ID},
                "values": [[str(time.time_ns()), message]],
            }
        ]
    }
    req = urllib.request.Request(
        LOKI_URL + "/loki/api/v1/push",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=2):
            return
    except (urllib.error.URLError, TimeoutError, OSError):
        return


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        state = snapshot()
        if self.path in {"/health", "/ready", "/observe"}:
            code = 200 if state["healthy"] else 503
            self._send(code, json.dumps(state).encode("utf-8"), "application/json")
            return
        if self.path == "/metrics":
            up = 1 if state["healthy"] else 0
            redis_up = 1 if state["redis_ready"] else 0
            body = (
                "# HELP lab_up Lab service health (1=healthy)\n"
                "# TYPE lab_up gauge\n"
                f'lab_up{{service="{SERVICE_ID}"}} {up}\n'
                "# HELP lab_redis_up Redis dependency health (1=ready)\n"
                "# TYPE lab_redis_up gauge\n"
                f'lab_redis_up{{service="{SERVICE_ID}"}} {redis_up}\n'
            ).encode("utf-8")
            self._send(200, body, "text/plain; version=0.0.4")
            return
        self._send(404, b'{"error":"not_found"}', "application/json")


def _heartbeat() -> None:
    while True:
        push_loki(f"{SERVICE_ID} heartbeat healthy={snapshot()['healthy']}")
        time.sleep(5)


def main() -> None:
    push_loki(f"{SERVICE_ID} started")
    threading.Thread(target=_heartbeat, daemon=True).start()
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
