"""Package-native agent Handler facade over the full V2.38.1 runtime bundle.

This module does **not** ship a simplified placeholder UI. ``Handler`` and
``infraops_main_startup`` come from the materialized upgrade-chain ``app.py``
(complete JARVIS pages, APIs, workers, CF Access, CSRF, admin auth).
"""
from __future__ import annotations

import json
from typing import Any

from resolver.bootstrap.runtime_loader import load_agent_runtime

VERSION = "2.38.1"

# Sensitive routes — fail closed without CF/admin trust (defense in depth).
_SENSITIVE_PREFIXES = (
    "/v1/recovery",
    "/v1/monitoring",
    "/metrics/workers",
    "/rollback-status",
    "/recovery-eligibility",
    "/recovery-readiness",
    "/v1/phase9",
)

_WRAPPED: type | None = None


def _runtime():
    return load_agent_runtime(materialize_if_missing=True)


def infraops_main_startup() -> None:
    """Start claim reconciliation + all observed workers (no HTTP listen)."""
    mod = _runtime()
    startup = getattr(mod, "infraops_main_startup", None)
    if not callable(startup):
        raise RuntimeError("runtime_missing_infraops_main_startup")
    startup()


def _wrap_handler(base_handler: type) -> type:
    class ParityHandler(base_handler):  # type: ignore[misc,valid-type]
        def _parity_sensitive(self, path: str) -> bool:
            clean = path.split("?", 1)[0]
            return any(clean == p or clean.startswith(p + "/") for p in _SENSITIVE_PREFIXES)

        def _parity_authorized(self) -> bool:
            """Fail-closed authorization (FIX-103).

            Calls ``origin_access_gate`` with its exact keyword contract
            (``path``, ``headers_get``, ``host_valid``, ``client_address``).
            Any exception — including signature/TypeError — denies access.
            """
            try:
                from resolver.cloudflare_access import (
                    access_enforced,
                    access_misconfigured,
                    access_required,
                    cloudflare_access_authorized,
                    origin_access_gate,
                )

                if access_misconfigured():
                    return False
                headers_get = self.headers.get
                if access_required() or access_enforced():
                    if not cloudflare_access_authorized(headers_get):
                        return False
                host_valid = True
                if hasattr(self, "valid") and callable(self.valid):
                    try:
                        host_valid = bool(self.valid())
                    except Exception:
                        return False
                # Exact contract from resolver.cloudflare_access.origin_access_gate.
                return bool(
                    origin_access_gate(
                        path=self.path,
                        headers_get=headers_get,
                        host_valid=host_valid,
                        client_address=getattr(self, "client_address", None),
                    )
                )
            except Exception:
                return False

        def _parity_must_authorize(self, path: str) -> bool:
            """Sensitive routes always; incomplete production CF denies everything."""
            if self._parity_sensitive(path):
                return True
            try:
                from resolver.cloudflare_access import access_misconfigured

                return bool(access_misconfigured())
            except Exception:
                return True

        def _parity_deny(self):
            try:
                from resolver.cloudflare_access import (
                    access_misconfigured,
                    origin_access_deny_reason,
                )

                err = origin_access_deny_reason()
                if access_misconfigured():
                    body = json.dumps({"error": err})
                else:
                    body = '{"error":"unauthorized"}'
            except Exception:
                body = '{"error":"unauthorized"}'
            if hasattr(self, "respond"):
                return self.respond(401, body)
            self.send_error(401)
            return None

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if self._parity_must_authorize(path) and not self._parity_authorized():
                return self._parity_deny()
            if path in ("/v1/phase9/smarthome", "/v1/phase9/incidents"):
                return self._phase9_read(path)
            return super().do_GET()

        def _phase9_read(self, path: str):
            """Runtime RO observe — composition root, never actuation."""
            from resolver.bootstrap.wiring import bootstrap_application

            boot = bootstrap_application()
            if path.endswith("/smarthome"):
                payload = boot.phase9_smarthome_snapshot()
            else:
                payload = boot.phase9_incident_snapshot()
            body = json.dumps(payload)
            if hasattr(self, "respond"):
                return self.respond(200, body)
            encoded = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return None

        def do_POST(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if self._parity_must_authorize(path) and not self._parity_authorized():
                return self._parity_deny()
            return super().do_POST()

    ParityHandler.__name__ = "Handler"
    ParityHandler.__qualname__ = "Handler"
    return ParityHandler


def resolve_handler() -> type:
    global _WRAPPED
    if _WRAPPED is None:
        mod = _runtime()
        base = getattr(mod, "Handler", None)
        if base is None:
            raise RuntimeError("runtime_missing_Handler")
        _WRAPPED = _wrap_handler(base)
    return _WRAPPED


def __getattr__(name: str) -> Any:
    if name == "Handler":
        return resolve_handler()
    raise AttributeError(name)
