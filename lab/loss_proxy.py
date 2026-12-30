#!/usr/bin/env python3
"""Userspace packet/connection loss proxy for kernels without sch_netem.

Drops a configured fraction of inbound TCP connections before forwarding to
the lab HTTP target. This is isolated-lab simulation only.
"""
from __future__ import annotations

import json
import os
import random
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_HOST = os.environ.get("INFRAOPS_LAB_BIND", "0.0.0.0")
DATA_PORT = int(os.environ.get("INFRAOPS_LAB_LOSS_PORT", "18082"))
ADMIN_PORT = int(os.environ.get("INFRAOPS_LAB_LOSS_ADMIN_PORT", "18083"))
UPSTREAM_HOST = os.environ.get("INFRAOPS_LAB_LOSS_UPSTREAM_HOST", "http-a")
UPSTREAM_PORT = int(os.environ.get("INFRAOPS_LAB_LOSS_UPSTREAM_PORT", "8080"))
LOCK = threading.Lock()
STATE = {"ratio": 0.0}


def current_ratio() -> float:
    with LOCK:
        return float(STATE["ratio"])


def set_ratio(value: float) -> float:
    ratio = min(1.0, max(0.0, float(value)))
    with LOCK:
        STATE["ratio"] = ratio
    return ratio


def _pipe(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle(client: socket.socket) -> None:
    try:
        if random.random() < current_ratio():
            return
        upstream = socket.create_connection((UPSTREAM_HOST, UPSTREAM_PORT), timeout=2)
    except OSError:
        client.close()
        return
    threading.Thread(target=_pipe, args=(client, upstream), daemon=True).start()
    _pipe(upstream, client)
    client.close()
    upstream.close()


def serve_data() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_HOST, DATA_PORT))
    sock.listen(64)
    while True:
        client, _addr = sock.accept()
        threading.Thread(target=_handle, args=(client,), daemon=True).start()


class Admin(BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        return

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._send(200, {"ratio": current_ratio(), "acceptance_scope": "isolated_lab"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
            ratio = set_ratio(payload.get("ratio", 0.0))
        except (ValueError, TypeError, json.JSONDecodeError):
            self._send(400, {"error": "invalid_ratio"})
            return
        self._send(200, {"ratio": ratio, "acceptance_scope": "isolated_lab"})


def main() -> None:
    threading.Thread(target=serve_data, daemon=True).start()
    ThreadingHTTPServer((LISTEN_HOST, ADMIN_PORT), Admin).serve_forever()


if __name__ == "__main__":
    main()
