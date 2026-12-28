"""Package-native agent Handler facade over the full V2.38.1 runtime bundle.

This module does **not** ship a simplified placeholder UI. ``Handler`` and
``infraops_main_startup`` come from the materialized upgrade-chain ``app.py``
(complete JARVIS pages, APIs, workers, CF Access, CSRF, admin auth).
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, is_dataclass
from typing import Any, Mapping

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
    "/v1/jarvis/features",
    "/api/digital-twin",
    "/v1/network",
    "/wan-policy-brief",
    "/hidden-problems",
    "/mikrotik-config-drift",
)

_ADVISORY_GET = frozenset({
    "/v1/jarvis/features", "/api/digital-twin/graph",
    "/api/digital-twin/predictive/readiness", "/api/digital-twin/predictive",
})

_PHASE9_GET = frozenset({"/v1/phase9/smarthome", "/v1/phase9/incidents"})

_NETWORK_PATHS = frozenset(
    (
        "/v1/network/intelligence",
        "/v1/network/path-loss",
        "/wan-policy-brief",
        "/hidden-problems",
        "/mikrotik-config-drift",
    )
)

_WRAPPED: type | None = None
_CONTAINER: Any = None


def bind_runtime_container(container: Any) -> None:
    """Bind the bootstrap composition root so HTTP can consume container.network."""
    global _CONTAINER
    _CONTAINER = container


def _jsonable(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {k: _jsonable(v) for k, v in asdict(value).items()}
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def network_http_payload(path: str, *, wan_path: str = "starlink") -> dict[str, Any]:
    """Read-only Phase 5 HTTP body from the bootstrapped network service."""
    container = _CONTAINER
    network = getattr(container, "network", None) if container is not None else None
    wiring = getattr(container, "network_wiring", None) if container is not None else None
    if network is None:
        return {
            "ok": False,
            "reason": "network_service_unwired",
            "authority": "none",
            "physical_writes": False,
            "execution_authorization": False,
            "production_go": False,
        }
    clean = path.split("?", 1)[0]
    if clean == "/wan-policy-brief":
        brief = network.wan_brief()
        body = _jsonable(brief)
        body["consumed_bootstrap_network"] = True
        return body
    if clean == "/hidden-problems":
        surface = network.hidden_problems(grafana_available=None, collector_available=None)
        body = _jsonable(surface)
        body["consumed_bootstrap_network"] = True
        return body
    if clean == "/mikrotik-config-drift":
        return {
            "ok": False,
            "reason": "drift_enrollment_required",
            "advisories": [],
            "full_config_overwrite": False,
            "automatic_restore": False,
            "authority": "none",
            "physical_writes": False,
            "consumed_bootstrap_network": True,
            "production_go": False,
        }
    path_loss = network.path_loss_context(wan_path=wan_path)
    return {
        "ok": True,
        "consumed_bootstrap_network": True,
        "path_loss": _jsonable(path_loss),
        "dependency_surfaces": _jsonable(network.dependency_surfaces()),
        "wiring": dict(wiring or {}),
        "authority": "none",
        "physical_writes": False,
        "execution_authorization": False,
        "production_go": False,
        "twin_memory": "wired" if wiring and wiring.get("twin_wired") and wiring.get("memory_wired")
                       else "unwired",
    }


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

        def _advisory_admin(self):
            try:
                from resolver.admin_browser_auth import CSRF_HEADER, application_admin_authorized
                from resolver.rbac import PERM_SETTINGS_ADMIN

                return application_admin_authorized(
                    host_valid=self.valid(), method="GET", path=self.path.split("?", 1)[0],
                    authorization_values=self.headers.get_all("Authorization") or [],
                    cookie_header=self.headers.get("Cookie"), csrf_header=self.headers.get(CSRF_HEADER),
                    origin_header=self.headers.get("Origin"), host_header=self.headers.get("Host"),
                    sec_fetch_site=self.headers.get("Sec-Fetch-Site"), access_headers=self.headers,
                    trusted_hosts=[h.strip() for h in os.getenv("JARVIS_TRUSTED_HOSTS", "").split(",")
                                   if h.strip()],
                    permission=PERM_SETTINGS_ADMIN,
                ) is True
            except Exception:
                return False

        def _advisory_read(self, path):
            if not self._advisory_admin():
                return self.respond(403, json.dumps({"ok": False, "error": "administrator_required"}))
            features = getattr(_CONTAINER, "advisory", None)
            unavailable = {"ok": False, "error": "advisory_unavailable", "production_go": False}
            if features is None:
                return self.respond(503, json.dumps(unavailable))
            try:
                if path == "/v1/jarvis/features":
                    body = features.summary()
                    status = 200 if body["ok"] else 503
                else:
                    from resolver.presentation.api.digital_twin import digital_twin_http_dispatch

                    status, body = digital_twin_http_dispatch(
                        self.path, method="GET", platform_factory=lambda: features.twin,
                        authorized=True,
                    )
                data = json.dumps(body, allow_nan=False)
            except Exception:
                status, data = 503, json.dumps(unavailable)
            return self.respond(status, data)

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if self._parity_must_authorize(path) and not self._parity_authorized():
                return self._parity_deny()
            if path in _ADVISORY_GET:
                return self._advisory_read(path)
            if (path in _PHASE9_GET or path in _NETWORK_PATHS) and not self._advisory_admin():
                if hasattr(self, "respond"):
                    return self.respond(403, json.dumps({"ok": False, "error": "administrator_required"}))
                return self.send_error(403)
            if path in _PHASE9_GET:
                return self._phase9_read(path)
            if path in _NETWORK_PATHS:
                body = network_http_payload(path)
                if hasattr(self, "respond"):
                    return self.respond(200, json.dumps(body))
                payload = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return None
            return super().do_GET()

        def _phase9_read(self, path: str):
            """Runtime RO observe — composition root, never actuation."""
            boot = _CONTAINER
            if boot is None:
                payload = {"ok": False, "reason": "phase9_runtime_unbound",
                           "physical_writes": False, "authority": "none",
                           "smart_home_actuation_blocked": True}
            elif path.endswith("/smarthome"):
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
