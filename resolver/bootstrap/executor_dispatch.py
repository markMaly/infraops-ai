"""Package-native executor dispatch facade over the full V2.38.1 runtime bundle.

No successful no-op placeholders. ``dispatch`` is the generated executor
``dispatch`` (all propose_*/full_auto_*/repair ops). Admission / E-Stop /
SO_PEERCRED remain enforced by ``executor_main`` before this runs.
"""
from __future__ import annotations

from typing import Any

from resolver.bootstrap.runtime_loader import load_executor_runtime


def dispatch(request: dict) -> dict:
    if not isinstance(request, dict):
        return {"status": "error", "error": "invalid_request"}
    mod = load_executor_runtime(materialize_if_missing=True)
    fn = getattr(mod, "dispatch", None)
    if not callable(fn):
        return {"status": "error", "error": "runtime_dispatch_missing"}
    result = fn(request)
    if result is None:
        # Never treat missing ops as success.
        op = request.get("_ui") or request.get("op")
        return {"status": "error", "error": "unsupported_operation", "op": op}
    if isinstance(result, dict):
        # Reject accidental placeholder success markers from older stubs.
        if result.get("note") == "ui_bridge_noop_under_estop_or_shadow":
            return {"status": "error", "error": "placeholder_response_forbidden"}
        return result
    if isinstance(result, list):
        # Device-operation and policy lists are the response body, not a wrapped value.
        return result
    return {"status": "ok", "result": result}


def __getattr__(name: str) -> Any:
    if name == "dispatch":
        return dispatch
    raise AttributeError(name)
