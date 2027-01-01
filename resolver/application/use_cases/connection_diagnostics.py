"""Structured connection diagnostics with bounded, read-only checks."""
import socket
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from resolver.application.ports.integration_management import integration_port_store
from resolver.application.use_cases.credential_manager import credential_manager_resolve_secret
from resolver.domain.integrations.health import integration_health_explain
from resolver.domain.integrations.ssh_identity import ssh_host_identity_decision


def _secret_bytes(secret):
    if secret is None:
        return None
    return secret if isinstance(secret, (bytes, bytearray)) else str(secret).encode("utf-8")


def _read_only_http_probe(endpoint, secret):
    parsed = urlsplit(endpoint if "://" in str(endpoint) else "https://" + str(endpoint))
    host = (parsed.hostname or "").lower()
    local = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme not in ("http", "https") or not host:
        return {"connected": False, "auth_ok": False}
    if parsed.scheme == "http" and not local:
        return {"connected": False, "auth_ok": False}
    token = _secret_bytes(secret) or b""
    request = urllib.request.Request(
        endpoint if "://" in str(endpoint) else parsed.geturl(),
        headers={"Authorization": "Bearer " + token.decode("utf-8", "replace"), "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            response.read(4096)
            return {"connected": True, "auth_ok": 200 <= int(response.status) < 300}
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {"connected": True, "auth_ok": False}
        return {"connected": True, "auth_ok": False, "permission_ok": False}
    except OSError:
        return {"connected": False, "auth_ok": False}


def connection_diagnostics_store(database):
    return integration_port_store(database)


def connection_diagnostics_run(database, integration, *, observed=None, now=None, secret=None):
    stamp = time.time() if now is None else now
    observed = dict(observed) if isinstance(observed, dict) else {}
    store = connection_diagnostics_store(database)
    if not integration:
        return integration_health_explain("DISABLED")
    if integration.get("enabled") is False and integration.get("draft") is not True:
        return integration_health_explain("DISABLED")
    profile_id = integration.get("credential_profile")
    if profile_id and store.auth_locked(profile_id, now=stamp):
        return integration_health_explain("RATE_LIMITED", detail="authentication_retry_lock")
    resolved = secret
    if profile_id:
        profile = store.get_profile(profile_id)
        if not profile or profile.get("state") in ("disabled", "revoked"):
            return integration_health_explain("CREDENTIAL_UNAVAILABLE")
        if profile.get("expires_at") and float(profile["expires_at"]) <= stamp:
            return integration_health_explain("CREDENTIAL_EXPIRED")
        if resolved is None:
            try:
                resolved = credential_manager_resolve_secret(database, profile_id)
            except Exception:
                return integration_health_explain("CREDENTIAL_UNAVAILABLE")
        if not observed and integration.get("endpoint"):
            observed.update(_read_only_http_probe(integration.get("endpoint"), resolved))
    kind = integration.get("integration_type")
    endpoint = integration.get("endpoint") or ""
    steps = []
    if kind == "ssh":
        parsed = urlsplit(endpoint if "://" in endpoint else "ssh://" + endpoint)
        host = parsed.hostname
        port = parsed.port or 22
        steps.append({"step": "dns_resolution", "ok": bool(host)})
        reachable = observed.get("tcp_ok")
        if reachable is None and host and observed.get("allow_network") is True:
            try:
                with socket.create_connection((host, port), timeout=3):
                    reachable = True
            except OSError:
                reachable = False
        steps.append({"step": "tcp_connection", "ok": reachable})
        steps.append({"step": "ssh_handshake", "ok": observed.get("handshake_ok")})
        trust = store.ssh_trust_get(host, port) if host else None
        decision = ssh_host_identity_decision(
            expected_fingerprint=(trust or {}).get("fingerprint") or integration.get("expected_host_fingerprint"),
            observed_fingerprint=observed.get("host_fingerprint"),
            enrolled=bool(trust and trust.get("state") == "trusted"),
        )
        steps.append({"step": "host_key_verification", "ok": decision["allowed"], "detail": decision})
        if not decision["allowed"]:
            state = decision["state"]
            result = integration_health_explain(state, detail=decision["reason"])
            result["steps"] = steps
            store.record_diagnostic(integration["id"], state, result, now=stamp)
            return result
        auth_ok = observed.get("auth_ok")
        steps.append({"step": "authentication", "ok": auth_ok})
        if auth_ok is False:
            store.auth_failure(profile_id or integration["id"], success=False, now=stamp)
            result = integration_health_explain("AUTHENTICATION_FAILED")
            result["steps"] = steps
            store.record_diagnostic(integration["id"], "AUTHENTICATION_FAILED", result, now=stamp)
            return result
        if observed.get("permission_ok") is False:
            result = integration_health_explain("AUTHORIZATION_FAILED")
            result["steps"] = steps
            store.record_diagnostic(integration["id"], "AUTHORIZATION_FAILED", result, now=stamp)
            return result
        steps.append({"step": "capability_verification", "ok": observed.get("capability_ok", True)})
        if reachable is True and auth_ok is True and observed.get("capability_ok", True) is not False:
            state = "HEALTHY"
        elif reachable is False:
            state = "DISCONNECTED"
        else:
            state = "UNKNOWN"
        result = integration_health_explain(state)
        result["steps"] = steps
        if profile_id and auth_ok:
            store.auth_failure(profile_id, success=True, now=stamp)
        store.record_diagnostic(integration["id"], state, result, now=stamp)
        return result
    # Generic bounded endpoint check. Tests inject observations; live probes stay optional.
    if observed.get("auth_ok") is False:
        if profile_id:
            store.auth_failure(profile_id, success=False, now=stamp)
        result = integration_health_explain("AUTHENTICATION_FAILED")
        store.record_diagnostic(integration["id"], result["state"], result, now=stamp)
        return result
    if observed.get("permission_ok") is False:
        result = integration_health_explain("AUTHORIZATION_FAILED")
        store.record_diagnostic(integration["id"], result["state"], result, now=stamp)
        return result
    if observed.get("rate_limited"):
        result = integration_health_explain("RATE_LIMITED")
        store.record_diagnostic(integration["id"], result["state"], result, now=stamp)
        return result
    if observed.get("connected") is False:
        result = integration_health_explain("DISCONNECTED")
        store.record_diagnostic(integration["id"], result["state"], result, now=stamp)
        return result
    state = "HEALTHY" if observed.get("connected") or observed.get("auth_ok") else "UNKNOWN"
    result = integration_health_explain(state)
    store.record_diagnostic(integration["id"], state, result, now=stamp)
    return result


def ssh_enroll_host_key(database, host, port, fingerprint, *, confirm, actor):
    if not confirm or not fingerprint:
        raise ValueError("fingerprint_confirmation_required")
    store = connection_diagnostics_store(database)
    current = store.ssh_trust_get(host, int(port))
    if current and current.get("fingerprint") != fingerprint and current.get("state") == "trusted":
        store.ssh_trust_put(host, int(port), current["fingerprint"], "changed_blocked")
        raise ValueError("changed_host_key_blocked")
    store.ssh_trust_put(host, int(port), fingerprint, "trusted")
    store.audit(actor, "ssh_host_enrolled", host, {"port": port, "fingerprint": fingerprint})
    return {"enrolled": True, "host": host, "port": int(port), "fingerprint": fingerprint}
