"""HTTP transport for the controlled staging recovery target."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


class RecoveryTargetTransport:
    """Mutates the same durable resource that /observe reports."""

    def __init__(self, base_url=None, unit=None):
        self.base = (base_url or os.environ.get("INFRAOPS_RECOVERY_TARGET_URL") or "http://recovery-target:8092").rstrip("/")
        self.unit = unit or "recovery-target"
        self._writes = 0

    def _json(self, method, path, payload=None, timeout=5):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base + path,
            data=data,
            method=method,
            headers={"Content-Type": "application/json"} if data else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                body = json.loads(raw) if raw else {}
                return resp.status, body
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                body = {"error": raw[:200]}
            return exc.code, body

    def read(self):
        code, body = self._json("GET", "/observe")
        healthy = body.get("healthy") is True and code == 200
        return {
            "ActiveState": "active" if healthy else "failed",
            "State": "running" if healthy else "exited",
            "resource_id": body.get("resource_id"),
            "mutation_count": body.get("mutation_count"),
            "observe_http": code,
            "source": "recovery_target_observe",
        }

    def start(self, dispatch):
        code, body = self._json("POST", "/start", {"dispatch": dispatch})
        if code == 200 and body.get("status") == "applied" and body.get("writes") == 1:
            self._writes += 1
            return True
        return False

    def fail(self, dispatch):
        code, body = self._json("POST", "/fail", {"dispatch": dispatch})
        return code == 200 and body.get("status") == "applied"

    def writes(self):
        return self._writes
