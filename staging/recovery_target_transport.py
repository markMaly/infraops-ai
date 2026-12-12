"""HTTP transport for the controlled staging recovery target.

Returns typed mutation results. Malformed responses are AMBIGUOUS — never
CONFIRMED_NOT_APPLIED.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

CONFIRMED_APPLIED = "CONFIRMED_APPLIED"
CONFIRMED_NOT_APPLIED = "CONFIRMED_NOT_APPLIED"
REJECTED_BEFORE_MUTATION = "REJECTED_BEFORE_MUTATION"
NO_OP = "NO_OP"
REPLAY_DETECTED = "REPLAY_DETECTED"
UNKNOWN = "UNKNOWN"
AMBIGUOUS = "AMBIGUOUS"


class RecoveryTargetTransport:
    """Mutates the same durable resource that /observe reports."""

    def __init__(self, base_url=None, unit=None, enrolled_resource_id=None):
        self.base = (
            base_url or os.environ.get("INFRAOPS_RECOVERY_TARGET_URL") or "http://recovery-target:8092"
        ).rstrip("/")
        self.unit = unit or "recovery-target"
        self.enrolled_resource_id = enrolled_resource_id or os.environ.get(
            "INFRAOPS_RECOVERY_TARGET_ID", "recovery-target:staging-v1"
        )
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
                raw = resp.read(65536)
                if len(raw) >= 65536:
                    return resp.status, None, "response_too_large"
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return resp.status, None, "invalid_json"
                if not isinstance(body, dict):
                    return resp.status, None, "invalid_body"
                return resp.status, body, None
        except urllib.error.HTTPError as exc:
            raw = exc.read(65536)
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                body = None
            return exc.code, body if isinstance(body, dict) else None, "http_error"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return None, None, type(exc).__name__

    def read(self):
        code, body, err = self._json("GET", "/observe")
        # Application-unhealthy is returned as HTTP 503 with storage_ok=true.
        if body is None or (err and err not in ("http_error",)):
            return {
                "ActiveState": "unknown",
                "State": "unknown",
                "observe_error": err or "invalid_response",
                "observe_http": code,
                "storage_ok": False,
                "source": "recovery_target_observe",
            }
        if body.get("storage_ok") is not True:
            return {
                "ActiveState": "unknown",
                "State": "unknown",
                "resource_id": body.get("resource_id"),
                "mutation_count": body.get("mutation_count"),
                "storage_ok": False,
                "storage_reason": body.get("storage_reason"),
                "observe_http": code,
                "source": "recovery_target_observe",
            }
        if body.get("resource_id") != self.enrolled_resource_id:
            return {
                "ActiveState": "unknown",
                "State": "unknown",
                "resource_id": body.get("resource_id"),
                "identity_mismatch": True,
                "storage_ok": body.get("storage_ok"),
                "observe_http": code,
                "source": "recovery_target_observe",
            }
        if body.get("healthy") is not True and body.get("healthy") is not False:
            return {
                "ActiveState": "unknown",
                "State": "unknown",
                "resource_id": body.get("resource_id"),
                "malformed_healthy": True,
                "storage_ok": True,
                "observe_http": code,
                "source": "recovery_target_observe",
            }
        if type(body.get("mutation_count")) is not int or body.get("mutation_count") < 0:
            return {
                "ActiveState": "unknown",
                "State": "unknown",
                "resource_id": body.get("resource_id"),
                "invalid_mutation_count": True,
                "storage_ok": True,
                "observe_http": code,
                "source": "recovery_target_observe",
            }
        healthy = body.get("healthy") is True and code == 200
        return {
            "ActiveState": "active" if healthy else "failed",
            "State": "running" if healthy else "exited",
            "resource_id": body.get("resource_id"),
            "mutation_count": body.get("mutation_count"),
            "last_dispatch": body.get("last_dispatch"),
            "storage_ok": True,
            "observe_http": code,
            "source": "recovery_target_observe",
        }

    def mutate(self, action, dispatch):
        """Typed mutation result. Prefer this over start()/fail() booleans."""
        if action not in ("start", "heal", "fail"):
            return {"ok": False, "mutation_result": REJECTED_BEFORE_MUTATION, "reason": "invalid_action"}
        path = "/" + ("start" if action == "start" else action)
        code, body, err = self._json("POST", path, {"dispatch": dispatch})
        if err in ("URLError", "TimeoutError", "OSError", "timeout"):
            return {"ok": False, "mutation_result": AMBIGUOUS, "reason": err, "dispatched": True}
        if err == "http_error" and code is not None and code >= 500:
            return {"ok": False, "mutation_result": AMBIGUOUS, "reason": f"http_{code}", "dispatched": True}
        if err or body is None or code != 200:
            # Client/schema errors before clear server apply → reject; else ambiguous.
            if code in (400, 404) or err in ("invalid_json", "invalid_body", "response_too_large"):
                return {
                    "ok": False,
                    "mutation_result": UNKNOWN,
                    "reason": err or f"http_{code}",
                    "dispatched": True,
                }
            return {
                "ok": False,
                "mutation_result": AMBIGUOUS,
                "reason": err or f"http_{code}",
                "dispatched": True,
            }
        if (
            isinstance(body.get("resource_id"), str)
            and body.get("resource_id")
            and body.get("resource_id") != self.enrolled_resource_id
        ):
            return {
                "ok": False,
                "mutation_result": AMBIGUOUS,
                "reason": "resource_identity_mismatch",
                "body": body,
            }
        result = body.get("mutation_result")
        status = body.get("status")
        writes = body.get("writes")
        if result == CONFIRMED_APPLIED or (status == "applied" and writes == 1):
            if type(writes) is not int or writes != 1:
                return {"ok": False, "mutation_result": AMBIGUOUS, "reason": "invalid_writes", "body": body}
            if type(body.get("mutation_count")) is not int:
                return {"ok": False, "mutation_result": AMBIGUOUS, "reason": "missing_mutation_count", "body": body}
            if body.get("dispatch") not in (None, dispatch) and body.get("dispatch") != dispatch:
                return {"ok": False, "mutation_result": AMBIGUOUS, "reason": "dispatch_mismatch", "body": body}
            self._writes += 1
            return {
                "ok": True,
                "mutation_result": CONFIRMED_APPLIED,
                "writes": 1,
                "mutation_count": body.get("mutation_count"),
                "resource_id": body.get("resource_id"),
                "body": body,
            }
        if result == REPLAY_DETECTED or status == "replay_blocked":
            return {
                "ok": False,
                "mutation_result": REPLAY_DETECTED,
                "writes": 0,
                "body": body,
            }
        if result == NO_OP or status in ("already_healthy", "already_failed"):
            return {
                "ok": False,
                "mutation_result": NO_OP,
                "writes": 0,
                "body": body,
            }
        if result == REJECTED_BEFORE_MUTATION or status in ("storage_blocked", "identity_mismatch", "corrupt_state"):
            return {
                "ok": False,
                "mutation_result": REJECTED_BEFORE_MUTATION,
                "writes": 0,
                "body": body,
            }
        if status == "applied":
            # Applied claimed without typed fields — treat conservatively.
            return {"ok": False, "mutation_result": AMBIGUOUS, "reason": "untyped_applied", "body": body}
        # Unrecognized success-shaped response is not confirmed zero writes.
        return {"ok": False, "mutation_result": UNKNOWN, "reason": "unrecognized_status", "body": body}

    def start(self, dispatch):
        """Compatibility: True only for confirmed apply; raises on ambiguity."""
        result = self.mutate("start", dispatch)
        if result.get("mutation_result") == CONFIRMED_APPLIED:
            return True
        if result.get("mutation_result") in (AMBIGUOUS, UNKNOWN):
            raise RuntimeError(f"ambiguous_mutation:{result.get('reason')}")
        return False

    def fail(self, dispatch):
        result = self.mutate("fail", dispatch)
        if result.get("mutation_result") == CONFIRMED_APPLIED:
            return True
        if result.get("mutation_result") in (AMBIGUOUS, UNKNOWN):
            raise RuntimeError(f"ambiguous_mutation:{result.get('reason')}")
        return False

    def writes(self):
        return self._writes
