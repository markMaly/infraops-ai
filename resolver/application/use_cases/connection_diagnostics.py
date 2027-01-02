"""Structured connection diagnostics with bounded, read-only checks."""
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from resolver.application.ports.integration_management import integration_port_store
from resolver.application.use_cases.credential_manager import credential_manager_resolve_secret
from resolver.domain.integrations.catalog import INTEGRATION_CATALOG
from resolver.domain.integrations.health import integration_health_explain
from resolver.domain.integrations.ssh_identity import ssh_host_identity_decision

_HTTP_TYPES = frozenset({
    "jira", "grafana", "prometheus", "mikrotik", "qnap", "technitium", "fibaro", "plex", "http", "ai_provider",
})
_IDENTITY_PATHS = {
    "jira": "/rest/api/2/myself",
    "grafana": "/api/user",
    "prometheus": "/api/v1/status/buildinfo",
    "technitium": "/api/user/session/get",
    "plex": "/identity",
    "mikrotik": "/rest/system/identity",
    "qnap": "/cgi-bin/authLogin.cgi",
    "fibaro": "/api/settings/info",
    "http": "/",
    "ai_provider": "/v1/models",
    "docker": "/version",
}


class _RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect_rejected", headers, fp)


def _secret_bytes(secret):
    if secret is None:
        return None
    return secret if isinstance(secret, (bytes, bytearray)) else str(secret).encode("utf-8")


def _origin(endpoint, kind=None):
    parsed = urlsplit(endpoint if "://" in str(endpoint) else "https://" + str(endpoint))
    host = (parsed.hostname or "").lower()
    if parsed.port:
        port = parsed.port
    elif parsed.scheme == "https":
        port = 443
    elif parsed.scheme == "http":
        port = 80
    elif kind == "ssh" or parsed.scheme == "ssh":
        port = 22
    else:
        port = None
    return parsed, host, port


def _destination_error(kind, endpoint):
    if not endpoint:
        return "missing_endpoint"
    parsed, host, port = _origin(endpoint, kind)
    if parsed.username or parsed.password:
        return "credential_in_destination"
    if not host or port is None or not (1 <= int(port) <= 65535):
        return "invalid_destination"
    if kind == "ssh":
        if parsed.scheme not in ("ssh", "") and "://" in str(endpoint):
            return "incompatible_transport"
        return None
    if kind == "docker" and parsed.scheme not in ("http", "https", "tcp", "unix"):
        return "incompatible_transport"
    if kind in _HTTP_TYPES or kind == "docker":
        local = host in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme == "http" and not local:
            return "incompatible_transport"
        if parsed.scheme not in ("http", "https"):
            return "incompatible_transport"
    return None


def _credential_binding_error(kind, profile):
    spec = INTEGRATION_CATALOG.get(kind) or {}
    allowed_types = set(spec.get("credential_types") or ())
    cred_type = (profile or {}).get("credential_type")
    if kind == "ssh" and cred_type not in ("ssh_private_key", "username_password"):
        return "incompatible_credential"
    if allowed_types and cred_type not in allowed_types:
        return "incompatible_credential"
    allowed = (profile or {}).get("allowed_integrations") or []
    if allowed and kind not in allowed:
        return "credential_scope_mismatch"
    return None


def _target_binding_error(profile, integration):
    targets = (profile or {}).get("allowed_targets") or []
    if not targets:
        return None
    _parsed, host, _port = _origin(integration.get("endpoint"), integration.get("integration_type"))
    allowed = {str(item).lower() for item in targets}
    if host in allowed or str(integration.get("id") or "").lower() in allowed or str(integration.get("endpoint") or "").lower() in allowed:
        return None
    return "credential_target_mismatch"


def _auth_headers(profile, secret, kind, *, send_auth):
    headers = {"Accept": "application/json"}
    if not send_auth:
        return headers
    token = _secret_bytes(secret)
    if not token:
        return None
    cred_type = (profile or {}).get("credential_type") or "api_token"
    if cred_type == "ssh_private_key":
        return None
    if cred_type not in ("api_token", "bearer_token", "username_password", None) and cred_type not in (INTEGRATION_CATALOG.get(kind) or {}).get("credential_types", ()):
        return None
    if kind == "plex":
        headers["X-Plex-Token"] = token.decode("utf-8", "replace")
        return headers
    if cred_type == "username_password":
        import base64
        headers["Authorization"] = "Basic " + base64.b64encode(token).decode("ascii")
        return headers
    headers["Authorization"] = "Bearer " + token.decode("utf-8", "replace")
    return headers


def _http_json(endpoint, path, profile, secret, *, timeout=3, kind=None, send_auth=True):
    parsed, host, _port = _origin(endpoint, kind)
    local = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "http" and not local:
        return {"connected": False, "reason": "incompatible_transport"}
    url = (endpoint.rstrip("/") if "://" in str(endpoint) else parsed.geturl().rstrip("/")) + path
    headers = _auth_headers(profile, secret, kind, send_auth=send_auth)
    if headers is None:
        return {"connected": False, "reason": "unsupported_authentication", "http_requests": 0}
    request = urllib.request.Request(url, headers=headers, method="GET")
    context = ssl.create_default_context()
    handlers = [_RejectRedirect(), urllib.request.HTTPSHandler(context=context)]
    if parsed.scheme == "http":
        handlers = [_RejectRedirect()]
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(65536)
            status = int(response.status)
            content_type = (response.headers.get("Content-Type") or "").lower()
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308) or "redirect" in str(exc.reason):
            return {"connected": True, "authenticated": False, "reason": "redirect_rejected", "http_requests": 1}
        if exc.code in (401,):
            return {"connected": True, "authenticated": False, "reason": "unauthorized", "http_requests": 1}
        if exc.code in (403,):
            return {"connected": True, "authenticated": True, "authorized": False, "reason": "forbidden", "http_requests": 1}
        return {"connected": True, "authenticated": False, "reason": "unexpected_status", "http_requests": 1}
    except ssl.SSLError:
        return {"connected": False, "authenticated": False, "reason": "certificate_invalid", "http_requests": 1}
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLError) or "CERTIFICATE" in str(reason).upper() or "SSL" in str(reason).upper():
            return {"connected": False, "authenticated": False, "reason": "certificate_invalid", "http_requests": 1}
        return {"connected": False, "authenticated": False, "reason": "unavailable", "http_requests": 1}
    except OSError as exc:
        if isinstance(exc, ssl.SSLError) or "CERTIFICATE" in str(exc).upper():
            return {"connected": False, "authenticated": False, "reason": "certificate_invalid", "http_requests": 1}
        return {"connected": False, "authenticated": False, "reason": "unavailable", "http_requests": 1}
    if status < 200 or status >= 300:
        return {"connected": True, "authenticated": False, "reason": "unexpected_status", "http_requests": 1}
    if "html" in content_type or raw[:32].lstrip().lower().startswith((b"<!doctype", b"<html")):
        return {"connected": True, "authenticated": False, "reason": "html_response", "http_requests": 1}
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return {"connected": True, "authenticated": False, "reason": "unexpected_schema", "http_requests": 1}
    return {"connected": True, "payload": payload, "http_requests": 1, "status": status}


def _identity_from_payload(kind, payload):
    if kind == "jira":
        if not isinstance(payload, dict):
            return None
        return payload.get("accountId") or payload.get("key") or payload.get("name") or payload.get("emailAddress")
    if kind == "grafana":
        if not isinstance(payload, dict):
            return None
        return payload.get("login") or payload.get("email") or payload.get("id")
    if kind == "docker":
        if isinstance(payload, dict) and (payload.get("Version") or payload.get("ApiVersion")):
            return payload.get("Version") or payload.get("ApiVersion")
        return None
    if kind == "prometheus":
        data = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(data, dict) and (data.get("version") or data.get("revision")):
            return data.get("version") or "prometheus"
        return None
    if kind == "technitium":
        if isinstance(payload, dict) and (payload.get("status") == "ok" or payload.get("username") or payload.get("displayName")):
            return payload.get("username") or payload.get("displayName") or "technitium"
        return None
    if kind == "plex":
        if isinstance(payload, dict) and (payload.get("machineIdentifier") or payload.get("version")):
            return payload.get("machineIdentifier") or payload.get("version")
        return None
    if kind == "ai_provider":
        if isinstance(payload, dict) and isinstance(payload.get("data"), list):
            return "ai_provider"
        return None
    if kind == "http":
        if isinstance(payload, dict):
            return payload.get("authenticated_identity") or payload.get("user") or payload.get("accountId")
        return None
    if kind in ("mikrotik", "fibaro", "qnap"):
        if isinstance(payload, dict) and payload:
            return payload.get("name") or payload.get("hostname") or payload.get("identity") or payload.get("id")
        return None
    return None


def _record(store, integration, state, result, stamp):
    store.record_diagnostic(integration["id"], state, result, now=stamp)
    return result


def _ssh_live_probe(endpoint, secret, profile, store):
    parsed = urlsplit(endpoint if "://" in str(endpoint) else "ssh://" + str(endpoint))
    host = parsed.hostname
    port = parsed.port or 22
    evidence = {"tcp_ok": False, "handshake_ok": False, "auth_ok": False, "capability_ok": False, "http_requests": 0}
    if not host:
        return evidence
    try:
        with socket.create_connection((host, port), timeout=3) as sock:
            evidence["tcp_ok"] = True
            sock.settimeout(3)
            banner = sock.recv(256)
            evidence["handshake_ok"] = banner.startswith(b"SSH-")
    except OSError:
        return evidence
    trust = store.ssh_trust_get(host, port)
    evidence["host_fingerprint"] = None
    if not evidence["handshake_ok"]:
        return evidence
    if (profile or {}).get("credential_type") != "ssh_private_key" or not secret:
        return evidence
    try:
        import io
        import paramiko
    except Exception:
        return evidence
    key = None
    material = secret.decode("utf-8", "replace") if isinstance(secret, (bytes, bytearray)) else str(secret)
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            key = cls.from_private_key(io.StringIO(material))
            break
        except (paramiko.SSHException, ValueError):
            continue
    if key is None or not trust or trust.get("state") != "trusted":
        return evidence
    expected = str(trust.get("fingerprint") or "")
    client = paramiko.SSHClient()

    class _EnrolledHostKey(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, _client, _hostname, remote_key):
            observed = remote_key.get_fingerprint()
            observed_text = observed.hex() if hasattr(observed, "hex") else str(observed)
            evidence["host_fingerprint"] = observed_text
            if not expected or observed_text != expected:
                raise paramiko.SSHException("host_key_mismatch")

    try:
        client.set_missing_host_key_policy(_EnrolledHostKey())
        username = (profile or {}).get("username") or "infraops"
        client.connect(host, port=port, username=username, pkey=key, timeout=3, banner_timeout=3, auth_timeout=3, allow_agent=False, look_for_keys=False)
        transport = client.get_transport()
        evidence["auth_ok"] = bool(transport and transport.is_authenticated())
        remote = transport.get_remote_server_key() if transport else None
        if remote is not None:
            evidence["host_fingerprint"] = remote.get_fingerprint().hex() if hasattr(remote.get_fingerprint(), "hex") else str(remote.get_fingerprint())
        if evidence["host_fingerprint"] != expected:
            evidence["auth_ok"] = False
            evidence["capability_ok"] = False
            return evidence
        if evidence["auth_ok"]:
            _stdin, stdout, _stderr = client.exec_command("uname -s", timeout=3)
            evidence["capability_ok"] = bool(stdout.read(64))
    except Exception:
        evidence["auth_ok"] = False
    finally:
        client.close()
    return evidence


def connection_diagnostics_store(database):
    return integration_port_store(database)


def connection_diagnostics_run(database, integration, *, observed=None, now=None, secret=None):
    stamp = time.time() if now is None else now
    injected = dict(observed) if isinstance(observed, dict) else None
    store = connection_diagnostics_store(database)
    if not integration:
        return integration_health_explain("DISABLED")
    kind = integration.get("integration_type")
    spec = INTEGRATION_CATALOG.get(kind)
    if not spec or not spec.get("adapter_available"):
        result = integration_health_explain("CONFIGURATION_INVALID", detail="unsupported_integration")
        result["http_requests"] = 0
        if integration.get("id"):
            store.record_diagnostic(integration["id"], "CONFIGURATION_INVALID", result, now=stamp)
        return result
    if integration.get("enabled") is False and integration.get("draft") is not True:
        return integration_health_explain("DISABLED")
    destination_error = _destination_error(kind, integration.get("endpoint"))
    if destination_error:
        result = integration_health_explain("CONFIGURATION_INVALID", detail=destination_error)
        result["http_requests"] = 0
        store.record_diagnostic(integration["id"], "CONFIGURATION_INVALID", result, now=stamp)
        return result
    profile_id = integration.get("credential_profile")
    profile = store.get_profile(profile_id) if profile_id else None
    if profile_id and store.auth_locked(profile_id, now=stamp):
        return integration_health_explain("RATE_LIMITED", detail="authentication_retry_lock")
    if profile_id:
        if not profile or profile.get("state") in ("disabled", "revoked"):
            return integration_health_explain("CREDENTIAL_UNAVAILABLE")
        if profile.get("expires_at") and float(profile["expires_at"]) <= stamp:
            return integration_health_explain("CREDENTIAL_EXPIRED")
        binding_error = _credential_binding_error(kind, profile) or _target_binding_error(profile, integration)
        if binding_error:
            result = integration_health_explain("CONFIGURATION_INVALID", detail=binding_error)
            result["http_requests"] = 0
            store.record_diagnostic(integration["id"], "CONFIGURATION_INVALID", result, now=stamp)
            return result
        if profile.get("environment") not in (None, "", "default", integration.get("environment") or "default"):
            result = integration_health_explain("CONFIGURATION_INVALID", detail="credential_environment_mismatch")
            result["http_requests"] = 0
            store.record_diagnostic(integration["id"], "CONFIGURATION_INVALID", result, now=stamp)
            return result
        if profile.get("site") not in (None, "", "default", integration.get("site") or "default"):
            result = integration_health_explain("CONFIGURATION_INVALID", detail="credential_site_mismatch")
            result["http_requests"] = 0
            store.record_diagnostic(integration["id"], "CONFIGURATION_INVALID", result, now=stamp)
            return result
    resolved = secret
    if profile_id and resolved is None and injected is None:
        try:
            resolved = credential_manager_resolve_secret(database, profile_id)
        except Exception:
            return integration_health_explain("CREDENTIAL_UNAVAILABLE")
        if not resolved and kind != "ssh":
            return integration_health_explain("CREDENTIAL_UNAVAILABLE")
    if kind == "ssh":
        observed = injected if injected is not None else _ssh_live_probe(integration.get("endpoint"), resolved, profile, store)
        return _ssh_diagnostic(store, integration, observed, stamp, profile_id)
    if kind == "webhook":
        result = integration_health_explain("UNKNOWN", detail="webhook_receive_only")
        result["http_requests"] = 0
        return _record(store, integration, "UNKNOWN", result, stamp)
    if injected is not None:
        return _observed_http_diagnostic(store, integration, injected, stamp, profile_id)
    path = _IDENTITY_PATHS.get(kind)
    if not path:
        result = integration_health_explain("CONFIGURATION_INVALID", detail="unsupported_diagnostic")
        result["http_requests"] = 0
        return _record(store, integration, "CONFIGURATION_INVALID", result, stamp)
    if profile_id and not resolved:
        result = integration_health_explain("CREDENTIAL_UNAVAILABLE")
        result["http_requests"] = 0
        return _record(store, integration, "CREDENTIAL_UNAVAILABLE", result, stamp)
    probe = _http_json(integration.get("endpoint"), path, profile or {"credential_type": "api_token"}, resolved, kind=kind)
    http_requests = int(probe.get("http_requests") or 0)
    if probe.get("reason") == "certificate_invalid":
        result = integration_health_explain("CERTIFICATE_INVALID")
        result["http_requests"] = http_requests
        return _record(store, integration, "CERTIFICATE_INVALID", result, stamp)
    if probe.get("reason") == "unsupported_authentication":
        result = integration_health_explain("CONFIGURATION_INVALID", detail="unsupported_authentication")
        result["http_requests"] = http_requests
        return _record(store, integration, "CONFIGURATION_INVALID", result, stamp)
    if not probe.get("connected"):
        result = integration_health_explain("DISCONNECTED")
        result["http_requests"] = http_requests
        return _record(store, integration, "DISCONNECTED", result, stamp)
    if probe.get("authorized") is False or probe.get("reason") == "forbidden":
        result = integration_health_explain("AUTHORIZATION_FAILED")
        result["http_requests"] = http_requests
        return _record(store, integration, "AUTHORIZATION_FAILED", result, stamp)
    identity = _identity_from_payload(kind, probe.get("payload"))
    if not identity:
        if profile_id:
            store.auth_failure(profile_id, success=False, now=stamp)
        result = integration_health_explain("AUTHENTICATION_FAILED", detail=probe.get("reason") or "authenticated_identity_missing")
        result["http_requests"] = http_requests
        result["authentication_evidence"] = False
        return _record(store, integration, "AUTHENTICATION_FAILED", result, stamp)
    if profile_id:
        anonymous = _http_json(integration.get("endpoint"), path, profile or {"credential_type": "api_token"}, None, kind=kind, send_auth=False)
        http_requests += int(anonymous.get("http_requests") or 0)
        anonymous_identity = _identity_from_payload(kind, anonymous.get("payload"))
        if anonymous_identity and str(anonymous_identity) == str(identity):
            result = integration_health_explain("AUTHENTICATION_FAILED", detail="authentication_unproven")
            result["http_requests"] = http_requests
            result["authentication_evidence"] = False
            return _record(store, integration, "AUTHENTICATION_FAILED", result, stamp)
    expected = ((integration.get("jira") or {}).get("account_id") if kind == "jira" else None) or integration.get("expected_identity")
    if expected and str(identity) != str(expected):
        result = integration_health_explain("AUTHORIZATION_FAILED", detail="unexpected_identity")
        result["http_requests"] = http_requests
        result["authenticated_identity"] = str(identity)[:120]
        return _record(store, integration, "AUTHORIZATION_FAILED", result, stamp)
    if kind == "grafana":
        permission_probe = _http_json(integration.get("endpoint"), "/api/search?limit=1", profile or {"credential_type": "api_token"}, resolved, kind=kind)
        http_requests += int(permission_probe.get("http_requests") or 0)
        if permission_probe.get("authorized") is False or not isinstance(permission_probe.get("payload"), list):
            result = integration_health_explain("AUTHORIZATION_FAILED", detail="grafana_read_unproven")
            result["http_requests"] = http_requests
            return _record(store, integration, "AUTHORIZATION_FAILED", result, stamp)
    if kind == "jira":
        project = (integration.get("jira") or {}).get("project")
        if project:
            project_probe = _http_json(integration.get("endpoint"), "/rest/api/2/project/" + str(project), profile or {"credential_type": "api_token"}, resolved, kind=kind)
            http_requests += int(project_probe.get("http_requests") or 0)
            if project_probe.get("authorized") is False or not isinstance(project_probe.get("payload"), dict) or not project_probe.get("payload", {}).get("key"):
                result = integration_health_explain("AUTHORIZATION_FAILED", detail="project_access_unproven")
                result["http_requests"] = http_requests
                return _record(store, integration, "AUTHORIZATION_FAILED", result, stamp)
    if profile_id:
        store.auth_failure(profile_id, success=True, now=stamp)
    result = integration_health_explain("HEALTHY")
    result["http_requests"] = http_requests
    result["authentication_evidence"] = True
    result["authenticated_identity"] = str(identity)[:120]
    result["secrets_returned"] = False
    return _record(store, integration, "HEALTHY", result, stamp)


def _ssh_diagnostic(store, integration, observed, stamp, profile_id):
    parsed = urlsplit(integration.get("endpoint") if "://" in str(integration.get("endpoint") or "") else "ssh://" + str(integration.get("endpoint") or ""))
    host = parsed.hostname
    port = parsed.port or 22
    steps = [
        {"step": "dns_resolution", "ok": bool(host)},
        {"step": "tcp_connection", "ok": observed.get("tcp_ok")},
        {"step": "ssh_handshake", "ok": observed.get("handshake_ok")},
    ]
    trust = store.ssh_trust_get(host, port) if host else None
    decision = ssh_host_identity_decision(
        expected_fingerprint=(trust or {}).get("fingerprint") or integration.get("expected_host_fingerprint"),
        observed_fingerprint=observed.get("host_fingerprint"),
        enrolled=bool(trust and trust.get("state") == "trusted"),
    )
    steps.append({"step": "host_key_verification", "ok": decision["allowed"], "detail": decision})
    if not decision["allowed"]:
        result = integration_health_explain(decision["state"], detail=decision["reason"])
        result["steps"] = steps
        result["http_requests"] = 0
        store.record_diagnostic(integration["id"], decision["state"], result, now=stamp)
        return result
    auth_ok = observed.get("auth_ok")
    steps.append({"step": "authentication", "ok": auth_ok})
    if auth_ok is False:
        store.auth_failure(profile_id or integration["id"], success=False, now=stamp)
        result = integration_health_explain("AUTHENTICATION_FAILED")
        result["steps"] = steps
        result["http_requests"] = 0
        store.record_diagnostic(integration["id"], "AUTHENTICATION_FAILED", result, now=stamp)
        return result
    if observed.get("permission_ok") is False:
        result = integration_health_explain("AUTHORIZATION_FAILED")
        result["steps"] = steps
        result["http_requests"] = 0
        store.record_diagnostic(integration["id"], "AUTHORIZATION_FAILED", result, now=stamp)
        return result
    steps.append({"step": "capability_verification", "ok": observed.get("capability_ok", True)})
    if observed.get("tcp_ok") is True and auth_ok is True and observed.get("capability_ok", True) is not False:
        state = "HEALTHY"
    elif observed.get("tcp_ok") is False:
        state = "DISCONNECTED"
    else:
        state = "UNKNOWN"
    result = integration_health_explain(state)
    result["steps"] = steps
    result["http_requests"] = 0
    if profile_id and auth_ok:
        store.auth_failure(profile_id, success=True, now=stamp)
    store.record_diagnostic(integration["id"], state, result, now=stamp)
    return result


def _observed_http_diagnostic(store, integration, observed, stamp, profile_id):
    """Test-injected observations. Live probes never treat HTTP success alone as authentication."""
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
    if observed.get("connected") is False:
        result = integration_health_explain("DISCONNECTED")
        store.record_diagnostic(integration["id"], result["state"], result, now=stamp)
        return result
    if observed.get("authenticated_identity") and observed.get("auth_ok") is True:
        result = integration_health_explain("HEALTHY")
        store.record_diagnostic(integration["id"], "HEALTHY", result, now=stamp)
        return result
    result = integration_health_explain("UNKNOWN", detail="authentication_evidence_required")
    store.record_diagnostic(integration["id"], "UNKNOWN", result, now=stamp)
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
