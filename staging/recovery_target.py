#!/usr/bin/env python3
"""Controlled external staging recovery target.

Exposes a durable unhealthy/healthy resource with a separate read-only
observation path and a dispatch-bound mutation interface. Lab only.
"""
from __future__ import annotations

import json
import os
import re
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HOST = os.environ.get("INFRAOPS_RECOVERY_TARGET_BIND", "0.0.0.0")
PORT = int(os.environ.get("INFRAOPS_RECOVERY_TARGET_PORT", "8092"))
DATA = Path(os.environ.get("INFRAOPS_RECOVERY_TARGET_DATA", "/var/lib/infraops-recovery-target"))
STATE_FILE = DATA / "state.json"
RESOURCE_ID = os.environ.get("INFRAOPS_RECOVERY_TARGET_ID", "recovery-target:staging-v1")
SHA256 = re.compile(r"^[a-f0-9]{64}$")
LOCK = threading.RLock()
STARTED = time.time()


def _default_state():
    return {
        "resource_id": RESOURCE_ID,
        "healthy": True,
        "mutation_count": 0,
        "last_dispatch": None,
        "history": [],
        "updated": time.time(),
    }


def load_state():
    DATA.mkdir(parents=True, exist_ok=True)
    if not STATE_FILE.exists():
        state = _default_state()
        save_state(state)
        return state
    raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("resource_id") != RESOURCE_ID:
        state = _default_state()
        save_state(state)
        return state
    return raw


def save_state(state):
    DATA.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, sort_keys=True, indent=2), encoding="utf-8")
    tmp.replace(STATE_FILE)


def observe():
    with LOCK:
        state = load_state()
        return {
            "resource_id": state["resource_id"],
            "healthy": state["healthy"] is True,
            "mutation_count": int(state.get("mutation_count") or 0),
            "last_dispatch": state.get("last_dispatch"),
            "updated": state.get("updated"),
            "source": "recovery_target_observe",
        }


def mutate(*, action, dispatch):
    if action not in ("fail", "heal", "start"):
        raise ValueError("invalid_action")
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    with LOCK:
        state = load_state()
        # Replay protection: same dispatch cannot mutate twice.
        history = state.get("history") or []
        if any(isinstance(row, dict) and row.get("dispatch") == dispatch for row in history):
            return {"status": "replay_blocked", "resource_id": state["resource_id"], "writes": 0}
        if action in ("heal", "start"):
            if state.get("healthy") is True:
                return {
                    "status": "already_healthy",
                    "resource_id": state["resource_id"],
                    "writes": 0,
                    "mutation_count": int(state.get("mutation_count") or 0),
                }
            state["healthy"] = True
        else:
            state["healthy"] = False
        state["mutation_count"] = int(state.get("mutation_count") or 0) + 1
        state["last_dispatch"] = dispatch
        state["updated"] = time.time()
        entry = {
            "action": action,
            "dispatch": dispatch,
            "observed": state["updated"],
            "healthy_after": state["healthy"],
            "mutation_count": state["mutation_count"],
        }
        history = list(history)
        history.append(entry)
        state["history"] = history[-50:]
        save_state(state)
        return {
            "status": "applied",
            "resource_id": state["resource_id"],
            "writes": 1,
            "healthy": state["healthy"],
            "mutation_count": state["mutation_count"],
            "dispatch": dispatch,
        }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _json(self, code, payload):
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read(self):
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > 65536:
            raise ValueError("Invalid body")
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Invalid JSON object")
        return payload

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/health", "/observe"):
            body = observe()
            # Read-only observation path: healthy resource returns 200, failed returns 503.
            code = 200 if body.get("healthy") is True else 503
            return self._json(code, body)
        if path == "/identity":
            return self._json(
                200,
                {
                    "resource_id": RESOURCE_ID,
                    "service": "infraops-recovery-target",
                    "uptime_seconds": round(time.time() - STARTED, 3),
                    "staging": True,
                },
            )
        if path == "/history":
            with LOCK:
                state = load_state()
            return self._json(200, {"resource_id": RESOURCE_ID, "history": state.get("history") or []})
        return self._json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            payload = self._read()
            if path == "/fail":
                return self._json(200, mutate(action="fail", dispatch=payload.get("dispatch")))
            if path in ("/heal", "/start"):
                return self._json(200, mutate(action="heal" if path == "/heal" else "start", dispatch=payload.get("dispatch")))
            return self._json(404, {"error": "not_found"})
        except Exception as exc:
            return self._json(400, {"error": str(exc)})


def main():
    DATA.mkdir(parents=True, exist_ok=True)
    load_state()
    server = ThreadingHTTPServer((HOST, PORT), Handler)

    def shutdown(*_args):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"infraops recovery target listening on {HOST}:{PORT} id={RESOURCE_ID}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
