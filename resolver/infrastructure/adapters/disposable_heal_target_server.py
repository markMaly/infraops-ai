#!/usr/bin/env python3
"""Disposable recovery-target HTTP server for Phase 6 sandbox probes.

Runs inside a local container. ``GET /health`` is the independent probe
surface. ``POST /recover`` is the remediator command surface. Command
success is not recovery evidence.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _State:
    def __init__(self, status: str, subject: str) -> None:
        self.status = status
        self.subject = subject


def _handler(state: _State):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A003
            return

        def _send(self, code: int, payload: dict[str, object]) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/health":
                self._send(404, {"status": "not_found"})
                return
            ok = state.status == "ok"
            self._send(
                200 if ok else 503,
                {
                    "status": state.status,
                    "subject": state.subject,
                    "probe": "http_health",
                    "command_surface": False,
                },
            )

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/recover":
                state.status = "ok"
                self._send(200, {"command": "ok", "status": state.status})
                return
            if path == "/fail":
                state.status = "failed"
                self._send(200, {"command": "ok", "status": state.status})
                return
            self._send(404, {"status": "not_found"})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--initial", default="failed", choices=("ok", "failed"))
    parser.add_argument("--subject", default="")
    args = parser.parse_args()
    state = _State(args.initial, str(args.subject or "").strip())
    server = ThreadingHTTPServer((args.host, args.port), _handler(state))
    server.serve_forever()


if __name__ == "__main__":
    main()
