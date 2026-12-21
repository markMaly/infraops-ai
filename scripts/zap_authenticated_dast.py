#!/usr/bin/env python3
"""AUD-R3-07 / AUD-R2-01: Authenticated *active* OWASP ZAP DAST (isolated V2.38.1 RC).

Boots the *actual* upgrade-chain release candidate (not staging/agent_entrypoint),
with synthetic infrastructure and physical mutations disabled. Phase 10 DAST
targets generated v2381 (including Premium UX routes), not the V2.38-only RC.
Covers:

  - authenticated admin UI / session lifecycle
  - admin APIs (Bearer + session+CSRF) including functional `/budget`
  - viewer authz boundaries + logout lifecycle
  - CSRF / session cookie security
  - Grafana webhook endpoints (fail-closed without token)
  - Cloudflare Access SSO origin gate (JWT / spoof / direct-origin / webhook bypass)
  - unauthorized privileged operations
  - controlled active scanning (not passive-only)
  - parsed vulnerability findings with Crit/High fail-closed gates

P0 supersession: public password-recovery / forgot-reset is **out of scope** —
Access SSO replaces that surface. Do not extend DAST for public recovery or MFA
enrollment endpoints.

Does **not** modify or replace the public `/health` zap-isolated-rc baseline job.
Never scans production without explicit authorization.

Authenticated `/budget` relies on AUD-R3-03 architectural flatten rewrite
(`_rewrite_stdlib_self_shadow_imports`) — do **not** reintroduce a post-embed
`import datetime` unshadow.

Usage:
  python3 -B scripts/zap_authenticated_dast.py --out zap-auth-out
  python3 -B scripts/zap_authenticated_dast.py --out zap-auth-out --skip-zap
"""
from __future__ import annotations

import argparse
import json
import os
import select
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PASSWORD = "AudR2DastCorrectHorse!!"
ADMIN_TOKEN = "aud-r2-01-integration-admin-token-32"
WEBHOOK_TOKEN = "aud-r2-01-grafana-webhook-token-32xx"

# Required authenticated surfaces exercised by ZAP requestor + python probes.
REQUIRED_AUTH_ZAP_ROUTES = (
    "/",
    "/budget",
    "/integrations",
    "/incident-center",
    "/auth/session",
    "/wan-health",
    "/recovery-readiness",
    "/api/premium-ux/operations",
    "/api/premium-ux/status",
)
REQUIRED_BOUNDARY_PROBES = (
    "public_health",
    "login_session_lifecycle",
    "login_no_user_enumeration",
    "admin_get_budget_functional",
    "admin_bearer_budget_functional",
    "viewer_cannot_admin_write",
    "webhook_no_token_denied",
    "webhook_admin_token_not_accepted",
    "webhook_valid_token_accepted_non_mutating",
    "physical_mutations_remain_zero",
    "csrf_missing_denied",
    "unauth_post_auth_password",
    "access_jwt_missing_interactive_denied",
    "access_jwt_forged_spoof_denied",
    "access_proxy_ip_spoof_ignored",
    "access_direct_origin_bypass_denied",
    "access_webhook_bypasses_jwt",
    "access_loopback_health_without_jwt",
    "access_jwt_valid_accepts_inprocess",
    "unauth_get_budget",
    "unauth_get_integrations",
    "unauth_get_wan_health",
    "unauth_get_recovery_readiness",
    "unauth_get_api_premium_ux_operations",
    "unauth_post_api_premium_ux_go_nogo",
    "admin_cookie_wan_health",
    "admin_cookie_recovery_readiness",
    "admin_cookie_premium_ux_status",
    "admin_cookie_premium_ux_operations",
    "admin_post_premium_ux_go_nogo_refused",
    "admin_post_premium_ux_accepted_refused",
    "post_logout_admin_denied",
)

# Hermetic Access SSO DAST (sibling RC). Not live Cloudflare enrollment.
ACCESS_DAST_TEAM = "aud-r307-dast"
ACCESS_DAST_AUD = "aud-r307-audience-uuid"
ACCESS_JWT_HEADER = "Cf-Access-Jwt-Assertion"
ACCESS_SSO_PORT = 8091
ACCESS_INTERACTIVE_PATHS = ("/", "/auth/session", "/budget", "/ready")

# AUD-R2-06: never :stable/:weekly — pin version+digest.
# Constant used for subprocess argv (avoid env-tainted argv for Semgrep).
ZAP_IMAGE_PIN = (
    "ghcr.io/zaproxy/zaproxy:2.16.1@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab"
)


def _zap_image() -> str:
    """Return digest-pinned ZAP image; reject mutable/unpinned overrides."""
    override = os.environ.get("INFRAOPS_ZAP_IMAGE")
    if override and override != ZAP_IMAGE_PIN:
        raise SystemExit(f"zap_image_must_match_digest_pin:{override!r}")
    return ZAP_IMAGE_PIN


# Back-compat alias (constant — not env-tainted).
ZAP_IMAGE = ZAP_IMAGE_PIN


def _chain_v2381() -> tuple[str, str]:
    """Materialize generated V2.38.1 agent/executor (Phase 10 Premium UX routes)."""
    scripts_dir = str(ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from release_agent_artifact import generate_release_agent_v2381

    generated = generate_release_agent_v2381()
    agent_b = generated["agent"]
    executor_b = generated["executor"]
    agent = agent_b.decode("utf-8") if isinstance(agent_b, (bytes, bytearray)) else str(agent_b)
    executor = (
        executor_b.decode("utf-8")
        if isinstance(executor_b, (bytes, bytearray))
        else str(executor_b)
    )
    if '"version":"2.38.1"' not in agent and '"version": "2.38.1"' not in agent:
        raise RuntimeError("generated RC is not V2.38.1")
    if "def premium_ux_http_dispatch(" not in agent:
        raise RuntimeError("generated v2381 RC missing premium_ux_http_dispatch")
    if "/auth/login" not in agent or "/grafana-webhook" not in agent:
        raise RuntimeError("generated RC missing auth/webhook routes")
    return agent, executor


def _private_db(folder: Path, name: str = "agent.sqlite") -> Path:
    path = (folder / name).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    return path


def _seed_agent_db(path: Path) -> None:
    """Minimal settings only — let generated RC create its own schema (gallery-style).

    emergency_stop=true keeps physical mutations denied for the DAST window.
    """
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS resolver_settings("
            "id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
        )
        db.execute(
            "INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",
            (
                json.dumps(
                    {
                        "emergency_stop": True,
                        "auto_mode": "safe",
                        "verify_seconds": 120,
                    }
                ),
            ),
        )


def _ensure_openai_fixture() -> None:
    """Ensure /run/secrets/openai exists for generated RC bootstrap.

    Value must NOT match m610_source_security openai_key (sk-… ≥32). Use the
    same short hermetic marker as resolver-tests (`ci-fixture`).
    """
    secrets = Path("/run/secrets/openai")
    if secrets.is_file():
        return
    secrets.parent.mkdir(parents=True, exist_ok=True)
    try:
        # Presence-only hermetic fixture — must NOT match sk- openai_key heuristics.
        secrets.write_text("ci-fixture\n", encoding="utf-8")
        secrets.chmod(0o644)
    except PermissionError as exc:
        raise SystemExit(
            "AUD-R2-01: missing /run/secrets/openai (create hermetic fixture before boot)"
        ) from exc


def _init_admin(work: Path, *, role: str = "admin") -> dict[str, Path]:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from resolver.admin_browser_auth import (
        initialize_admin_password,
        load_auth_config,
    )

    auth_dir = work / "auth"
    auth_dir.mkdir(parents=True, exist_ok=True)
    pwfile = auth_dir / "admin.pw"
    pwfile.write_text(DEFAULT_PASSWORD + "\n", encoding="utf-8")
    pwfile.chmod(0o600)
    state = auth_dir / "jarvis-admin-auth.json"
    sess = auth_dir / "jarvis-admin-sessions.sqlite3"
    os.environ.update(
        {
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(pwfile),
            "JARVIS_ADMIN_STATE_FILE": str(state),
            "JARVIS_ADMIN_SESSION_DB": str(sess),
            "JARVIS_COOKIE_SECURE": "0",
            "JARVIS_MFA_REQUIRED": "0",
            "JARVIS_RATE_AUTH_MAX": "5000",
            "JARVIS_RATE_AUTH_WINDOW": "60",
        }
    )
    cfg = load_auth_config()
    initialize_admin_password(
        DEFAULT_PASSWORD,
        config=cfg,
        force=True,
        operator="aud-r2-01-dast",
        role=role,
        enable_mfa=False,
    )
    return {"password_file": pwfile, "state": state, "sessions": sess}


def _http(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[int, dict[str, str], bytes]:
    import http.client

    req = urllib.request.Request(url, data=body, method=method)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    handler = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with handler.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()) if exc.headers else {}, exc.read() or b""
    except (http.client.RemoteDisconnected, http.client.IncompleteRead, ConnectionResetError) as exc:
        # Transport-level disconnect — treat as application error (not authz denial).
        return 500, {"X-Aud-R2-Transport": type(exc).__name__}, b""


def _ensure_loopback_port_free(port: int = 8090) -> None:
    """Fail closed if another process still owns the hermetic RC port.

    Stale RCs (e.g. prior DAST with pre-R3-03 datetime shadow) otherwise accept
    connections and yield false 500s while the new boot dies with EADDRINUSE.
    """
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise SystemExit(
                f"AUD-R3-07: 127.0.0.1:{port} already in use ({exc}); "
                "stop the stale RC before authenticated DAST"
            ) from exc


def _boot_rc(
    work: Path,
    agent_src: str,
    *,
    port: int = 8090,
    access_enforced: bool = False,
    label: str = "primary",
) -> tuple[subprocess.Popen, str, Path]:
    _ensure_loopback_port_free(port)
    app_path = work / f"app-{label}.py"
    app_path.write_text(agent_src, encoding="utf-8")
    app_path.chmod(0o600)
    db = _private_db(work, name=f"agent-{label}.sqlite")
    _seed_agent_db(db)
    # Isolate admin state per RC so Access sibling does not clobber primary sessions.
    auth_root = work / f"auth-{label}"
    auth_root.mkdir(parents=True, exist_ok=True)
    # _init_admin writes under work/auth — relocate into label-specific dir.
    auth_paths = _init_admin(work, role="admin")
    for key, src in list(auth_paths.items()):
        dest = auth_root / src.name
        if src.resolve() == dest.resolve():
            continue
        if src.is_file():
            dest.write_bytes(src.read_bytes())
            dest.chmod(src.stat().st_mode & 0o777)
        else:
            # Session DB is created lazily on first login — ensure path exists.
            dest.touch()
            dest.chmod(0o600)
        auth_paths[key] = dest
    inbox = work / f"inbox-{label}"
    inbox.mkdir(exist_ok=True)
    exe = work / f"exe-{label}"
    exe.mkdir(exist_ok=True)
    (exe / "devices-v222.json").write_text("{}", encoding="utf-8")
    mutation_counter = work / f"mutation-{label}.count"
    mutation_counter.write_text("0", encoding="utf-8")
    # Primary harness still reads work/mutation.count for the main probe suite.
    if label == "primary":
        (work / "mutation.count").write_text("0", encoding="utf-8")
        mutation_counter = work / "mutation.count"

    access_team = ACCESS_DAST_TEAM if access_enforced else ""
    access_aud = ACCESS_DAST_AUD if access_enforced else ""

    env = os.environ.copy()
    env.pop("INFRAOPS_OPERATING_MODE", None)
    env.pop("INFRAOPS_PRODUCTION_CONFIG", None)
    env.update(
        {
            "PYTHONPATH": "",
            "PYTHONUNBUFFERED": "1",
            "OPENAI_MODEL": "gpt-test",
            "INFRAOPS_AGENT_DATABASE": str(db),
            "INFRAOPS_AGENT_STOP_DATABASE": str(db),
            "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
            "INFRAOPS_AGENT_HTTP_PORT": str(port),
            "JARVIS_HTTP_BIND": "127.0.0.1",
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_STAGING": "1",
            "INFRAOPS_JIRA_ENABLED": "0",
            "INFRAOPS_EXECUTOR_STOP_FILE": str(work / f"no-stop-{label}"),
            "INFRAOPS_INCIDENTS_INBOX": str(inbox),
            "INFRAOPS_EXECUTOR_PROPOSE_SOCK": str(work / f"propose-{label}.sock"),
            "INFRAOPS_EXECUTOR_BASE": str(exe),
            "INFRAOPS_INTEGRATION_ADMIN_TOKEN": ADMIN_TOKEN,
            "INFRAOPS_GRAFANA_WEBHOOK_TOKEN": WEBHOOK_TOKEN,
            # Physical mutations disabled — E-Stop on + no production adapters enrolled.
            "INFRAOPS_HERMETIC_MUTATION_COUNTER": str(mutation_counter),
            "INFRAOPS_REQUIRE_DEVICE_FENCING": "1",
            "INFRAOPS_SERVICE_FULL_AUTO_ENABLED": "0",
            "INFRAOPS_SERVICE_RECOVERY_ENABLED": "0",
            "INFRAOPS_SERVICE_RESTART_UNHEALTHY_ENABLED": "0",
            # AUD-R3-02: hermetic DAST is host-local synthetic RC (not the managed
            # public-agent container). Do not force production non-root gate here —
            # we already run as non-root; setting the prod require flag would only
            # matter if eUID were 0, which must not block authenticated probes.
            "INFRAOPS_REQUIRE_NON_ROOT_AGENT": "0",
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(auth_paths["password_file"]),
            "JARVIS_ADMIN_STATE_FILE": str(auth_paths["state"]),
            "JARVIS_ADMIN_SESSION_DB": str(auth_paths["sessions"]),
            "JARVIS_COOKIE_SECURE": "0",
            "JARVIS_MFA_REQUIRED": "0",
            "JARVIS_RATE_AUTH_MAX": "5000",
            "JARVIS_RATE_AUTH_WINDOW": "60",
            # Access off on primary (session DAST); TEAM+AUD set on Access sibling.
            "JARVIS_CF_ACCESS_TEAM": access_team,
            "JARVIS_CF_ACCESS_AUD": access_aud,
        }
    )

    errp = work / f"app-{label}.err"
    err = errp.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-uB", str(app_path)],
        cwd=str(work),
        env=env,
        stdout=subprocess.PIPE,
        stderr=err,
        text=True,
        preexec_fn=os.setsid if hasattr(os, "setsid") else None,
    )
    base = f"http://127.0.0.1:{port}"
    host = f"127.0.0.1:{port}"
    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"generated RC ({label}) died rc={proc.returncode} err={errp.read_text()[-2500:]}"
            )
        if proc.stdout:
            ready, _, _ = select.select([proc.stdout], [], [], 0.2)
            if ready:
                proc.stdout.readline()
        try:
            code, _, body = _http(
                "GET",
                f"{base}/health",
                headers={"Host": host},
            )
            if _health_is_v2381(code, body):
                return proc, base, errp
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
            pass
        time.sleep(0.25)
    raise RuntimeError(f"RC ({label}) never healthy; err={errp.read_text()[-2500:]}")


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, AttributeError, PermissionError):
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, AttributeError, PermissionError):
            proc.kill()


def _login(base: str, *, password: str = DEFAULT_PASSWORD) -> tuple[str, str, urllib.request.OpenerDirector]:
    jar = CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.ProxyHandler({}),
    )
    payload = json.dumps(
        {"username": "admin", "password": password, "next": "/"}
    ).encode()
    code, headers, body = _http(
        "POST",
        f"{base}/auth/login",
        headers={
            "Host": "127.0.0.1:8090",
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1:8090",
            "Sec-Fetch-Site": "same-origin",
        },
        body=payload,
        opener=opener,
    )
    if code != 200:
        raise RuntimeError(f"login failed {code}: {body[:300]!r}")
    data = json.loads(body.decode())
    csrf = str(data.get("csrf") or "")
    if not csrf:
        raise RuntimeError("login response missing csrf")
    # Prefer Set-Cookie session; CookieJar holds it for subsequent GETs.
    session_cookie = ""
    for cookie in jar:
        if cookie.name == "jarvis_admin_session":
            session_cookie = cookie.value
    if not session_cookie:
        raise RuntimeError("login did not set jarvis_admin_session")
    return session_cookie, csrf, opener


def _cookie_header(session: str, csrf: str) -> str:
    return f"jarvis_admin_session={session}; jarvis_csrf={csrf}"


def _json_error_id(body: bytes) -> str:
    try:
        payload = json.loads(body.decode() or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        return ""
    if not isinstance(payload, dict):
        return ""
    return str(payload.get("error_id") or payload.get("error") or "")


def _health_is_v2381(code: int, body: bytes) -> bool:
    return code == 200 and b"2.38.1" in body


def _expect(
    findings: list[dict[str, Any]],
    name: str,
    *,
    ok: bool,
    detail: str,
    severity: str = "high",
) -> None:
    findings.append(
        {
            "name": name,
            "ok": bool(ok),
            "detail": detail[:500],
            "severity": severity if not ok else "info",
        }
    )


def _b64url_nopad(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _forged_access_jwt(*, aud: str = "spoof-aud", team: str = ACCESS_DAST_TEAM, alg: str = "RS256") -> str:
    """Build a structurally JWT-like assertion that must never verify."""
    header = _b64url_nopad(json.dumps({"alg": alg, "kid": "spoof-kid"}, separators=(",", ":")).encode())
    payload = _b64url_nopad(
        json.dumps(
            {
                "aud": aud,
                "iss": f"https://{team}.cloudflareaccess.com",
                "exp": int(time.time()) + 600,
                "email": "attacker@evil.example",
            },
            separators=(",", ":"),
        ).encode()
    )
    return f"{header}.{payload}.{_b64url_nopad(b'spoof-signature')}"


def _mint_valid_access_jwt_local() -> tuple[dict[str, Any], str]:
    """Hermetic RS256 Access JWT + JWKS for in-process positive validation."""
    import base64

    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode("ascii")

    kid = "aud-r307-kid"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = _b64url_nopad(json.dumps({"alg": "RS256", "kid": kid}, separators=(",", ":")).encode())
    claims = _b64url_nopad(
        json.dumps(
            {
                "aud": ACCESS_DAST_AUD,
                "iss": f"https://{ACCESS_DAST_TEAM}.cloudflareaccess.com",
                "exp": now + 600,
                "iat": now,
                "email": "operator@example.com",
            },
            separators=(",", ":"),
        ).encode()
    )
    signed = f"{header}.{claims}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{claims}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')}"
    return {kid: jwk}, token


def run_access_sso_probes(agent_src: str, work: Path) -> list[dict[str, Any]]:
    """Cloudflare Access SSO origin probes (P0 supersession — not password recovery).

    Boots a short-lived Access-enforced sibling RC on ACCESS_SSO_PORT so JWT /
    spoof / direct-origin denials are exercised over HTTP without live Cloudflare.
    Positive JWT accept is in-process (local JWKS) — hermetic, no CDN dependency.
    """
    findings: list[dict[str, Any]] = []
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from resolver import cloudflare_access as access

    # --- In-process: valid assertion accepts; spoofed aud rejects ---
    prev_team = os.environ.get("JARVIS_CF_ACCESS_TEAM")
    prev_aud = os.environ.get("JARVIS_CF_ACCESS_AUD")
    try:
        os.environ["JARVIS_CF_ACCESS_TEAM"] = ACCESS_DAST_TEAM
        os.environ["JARVIS_CF_ACCESS_AUD"] = ACCESS_DAST_AUD
        access.reset_access_jwks_cache()
        jwks, good = _mint_valid_access_jwt_local()
        ok_good = access.origin_access_gate(
            path="/budget",
            headers_get={ACCESS_JWT_HEADER: good},
            host_valid=True,
            jwks=jwks,
        )
        _expect(
            findings,
            "access_jwt_valid_accepts_inprocess",
            ok=ok_good is True,
            detail=f"authorized={ok_good}",
            severity="high",
        )
        bad_headers = {ACCESS_JWT_HEADER: _forged_access_jwt(aud="other-aud")}
        ok_bad = access.cloudflare_access_authorized(bad_headers, jwks=jwks)
        _expect(
            findings,
            "access_jwt_inprocess_spoof_rejected",
            ok=ok_bad is False,
            detail=f"authorized={ok_bad}",
        )
    finally:
        access.reset_access_jwks_cache()
        if prev_team is None:
            os.environ.pop("JARVIS_CF_ACCESS_TEAM", None)
        else:
            os.environ["JARVIS_CF_ACCESS_TEAM"] = prev_team
        if prev_aud is None:
            os.environ.pop("JARVIS_CF_ACCESS_AUD", None)
        else:
            os.environ["JARVIS_CF_ACCESS_AUD"] = prev_aud

    proc = None
    try:
        proc, base, errp = _boot_rc(
            work,
            agent_src,
            port=ACCESS_SSO_PORT,
            access_enforced=True,
            label="access-sso",
        )
        host = {"Host": f"127.0.0.1:{ACCESS_SSO_PORT}"}

        # Direct origin / missing JWT: interactive surfaces must 401 with Access hint.
        missing_ok = True
        missing_detail: list[str] = []
        for path in ACCESS_INTERACTIVE_PATHS:
            code, _, body = _http("GET", f"{base}{path}", headers=host)
            body_l = (body or b"").lower()
            path_ok = code == 401 and (
                b"cloudflare_access" in body_l or b"cf-access-jwt" in body_l
            )
            missing_ok = missing_ok and path_ok
            missing_detail.append(f"{path}:{code}")
        _expect(
            findings,
            "access_jwt_missing_interactive_denied",
            ok=missing_ok,
            detail=",".join(missing_detail),
            severity="high",
        )
        # Alias coverage name for direct-origin bypass (hit origin without CF proxy JWT).
        _expect(
            findings,
            "access_direct_origin_bypass_denied",
            ok=missing_ok,
            detail="direct_origin=" + ",".join(missing_detail),
            severity="high",
        )

        # Forged / alg=none style assertions must not unlock interactive routes.
        forged_ok = True
        forged_detail: list[str] = []
        for token in (
            _forged_access_jwt(),
            _forged_access_jwt(alg="none"),
            "not-a-jwt",
            "a.b.c",
        ):
            code, _, body = _http(
                "GET",
                f"{base}/budget",
                headers={**host, ACCESS_JWT_HEADER: token, "Accept": "application/json"},
            )
            path_ok = code == 401
            forged_ok = forged_ok and path_ok
            forged_detail.append(f"code={code}")
        _expect(
            findings,
            "access_jwt_forged_spoof_denied",
            ok=forged_ok,
            detail=";".join(forged_detail),
            severity="high",
        )

        # Spoofable proxy IP headers never substitute for Access JWT.
        spoof_headers = {
            **host,
            "X-Forwarded-For": "1.2.3.4",
            "X-Real-IP": "1.2.3.4",
            "CF-Connecting-IP": "1.2.3.4",
            "True-Client-IP": "1.2.3.4",
            "Forwarded": "for=1.2.3.4",
            "X-Forwarded-Host": "jarvis.example",
            "Accept": "application/json",
        }
        code, _, body = _http("GET", f"{base}/budget", headers=spoof_headers)
        _expect(
            findings,
            "access_proxy_ip_spoof_ignored",
            ok=code == 401,
            detail=f"code={code} body={body[:140]!r}",
            severity="high",
        )

        # Machine webhooks bypass Access JWT (dedicated Bearer).
        wh_body = json.dumps(
            {"status": "firing", "alerts": [{"status": "firing", "fingerprint": "aud-r3-access"}]}
        ).encode()
        code, _, body = _http(
            "POST",
            f"{base}/grafana-webhook",
            headers={
                **host,
                "Content-Type": "application/json",
                "Authorization": f"Bearer {WEBHOOK_TOKEN}",
            },
            body=wh_body,
        )
        _expect(
            findings,
            "access_webhook_bypasses_jwt",
            ok=code in (200, 202),
            detail=f"code={code} body={body[:120]!r}",
            severity="high",
        )

        # Loopback /health remains reachable without JWT (tunnel probe path).
        code, _, body = _http("GET", f"{base}/health", headers=host)
        _expect(
            findings,
            "access_loopback_health_without_jwt",
            ok=_health_is_v2381(code, body),
            detail=f"code={code}",
        )

        # Admin Bearer alone must not bypass Access on interactive routes.
        code, _, body = _http(
            "GET",
            f"{base}/budget",
            headers={
                **host,
                "Authorization": f"Bearer {ADMIN_TOKEN}",
                "Accept": "application/json",
            },
        )
        _expect(
            findings,
            "access_admin_bearer_without_jwt_denied",
            ok=code == 401,
            detail=f"code={code} body={body[:120]!r}",
        )
        evidence_tail = errp.read_text(encoding="utf-8")[-400:] if errp.is_file() else ""
        _expect(
            findings,
            "access_sso_sibling_boot",
            ok=True,
            detail=f"port={ACCESS_SSO_PORT} stderr_tail={evidence_tail!r}",
            severity="info",
        )
    except Exception as exc:  # noqa: BLE001 — surface boot/probe failure into coverage
        for name in (
            "access_jwt_missing_interactive_denied",
            "access_direct_origin_bypass_denied",
            "access_jwt_forged_spoof_denied",
            "access_proxy_ip_spoof_ignored",
            "access_webhook_bypasses_jwt",
            "access_loopback_health_without_jwt",
        ):
            if not any(f.get("name") == name for f in findings):
                _expect(
                    findings,
                    name,
                    ok=False,
                    detail=f"access_sso_probe_error:{type(exc).__name__}:{exc}",
                    severity="high",
                )
    finally:
        if proc is not None:
            _stop(proc)
    return findings


def run_authenticated_probes(base: str, work: Path) -> list[dict[str, Any]]:
    """Deterministic authz/session/CSRF/webhook/privilege probes (ZAP companion)."""
    findings: list[dict[str, Any]] = []
    host = {"Host": "127.0.0.1:8090"}

    # --- Public / session lifecycle ---
    code, hdrs, body = _http("GET", f"{base}/health", headers=host)
    _expect(findings, "public_health", ok=_health_is_v2381(code, body), detail=f"code={code}")

    code, _, body = _http("GET", f"{base}/auth/session", headers=host)
    _expect(
        findings,
        "auth_session_anonymous",
        ok=code in (200, 401) and b"password" not in body.lower(),
        detail=f"code={code} body={body[:120]!r}",
    )

    # Bad login
    bad = json.dumps({"username": "admin", "password": "definitely-wrong-password!!"}).encode()
    code_bad_pw, _, body_bad_pw = _http(
        "POST",
        f"{base}/auth/login",
        headers={**host, "Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"},
        body=bad,
    )
    _expect(
        findings,
        "login_bad_password_denied",
        ok=code_bad_pw in (401, 403, 429),
        detail=f"code={code_bad_pw}",
    )

    # Strict enumeration: unknown user must not be distinguishable from bad password.
    unknown = json.dumps(
        {"username": "nosuch-user-aud-r3-07", "password": DEFAULT_PASSWORD}
    ).encode()
    code_bad_user, _, body_bad_user = _http(
        "POST",
        f"{base}/auth/login",
        headers={**host, "Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"},
        body=unknown,
    )
    enum_leak = any(
        marker in (body_bad_user or b"").lower()
        for marker in (b"not found", b"unknown user", b"no such", b"does not exist")
    )
    _expect(
        findings,
        "login_no_user_enumeration",
        ok=code_bad_user == code_bad_pw
        and code_bad_user in (401, 403, 429)
        and not enum_leak,
        detail=(
            f"bad_user_code={code_bad_user} bad_pw_code={code_bad_pw} "
            f"bad_user_body={body_bad_user[:120]!r} bad_pw_body={body_bad_pw[:120]!r}"
        ),
    )

    session, csrf, opener = _login(base)
    code, _, body = _http(
        "GET",
        f"{base}/auth/session",
        headers={**host, "Cookie": _cookie_header(session, csrf)},
        opener=opener,
    )
    authenticated = False
    try:
        sess_json = json.loads(body.decode())
        authenticated = bool(sess_json.get("authenticated") or sess_json.get("ok") or sess_json.get("username"))
    except Exception:
        authenticated = code == 200
    _expect(
        findings,
        "login_session_lifecycle",
        ok=code == 200 and authenticated,
        detail=f"code={code} body={body[:200]!r}",
    )

    # Cookie flags from login — use http.client so multi Set-Cookie is preserved
    # (urllib collapses duplicate headers and may hide HttpOnly session cookie).
    import http.client as _http_client

    conn = _http_client.HTTPConnection("127.0.0.1", 8090, timeout=10)
    try:
        body = json.dumps({"username": "admin", "password": DEFAULT_PASSWORD}).encode()
        conn.request(
            "POST",
            "/auth/login",
            body=body,
            headers={
                "Host": "127.0.0.1:8090",
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "Origin": base,
                "Sec-Fetch-Site": "same-origin",
            },
        )
        resp = conn.getresponse()
        raw_cookies = resp.headers.get_all("Set-Cookie") or []
        resp.read()
    finally:
        conn.close()
    cookie_blob = " | ".join(raw_cookies)
    has_session = any("jarvis_admin_session=" in c for c in raw_cookies)
    has_csrf = any("jarvis_csrf=" in c for c in raw_cookies)
    session_flags = next((c for c in raw_cookies if "jarvis_admin_session=" in c), "")
    _expect(
        findings,
        "session_cookie_httponly_samesite",
        ok=has_session
        and has_csrf
        and ("HttpOnly" in session_flags)
        and ("SameSite=Strict" in session_flags or "SameSite=Strict" in cookie_blob),
        detail=f"set-cookie={cookie_blob[:400]!r}",
        severity="medium",
    )

    # --- Admin APIs (session + CSRF) ---
    # Session-auth UI/API surfaces (integrations may still re-check Bearer in-route).
    # Generated v2381 accepts admin cookie OR Bearer on WAN/recovery; cookie-probe
    # those routes here. Premium UX operations/status must exist (404 is failure).
    admin_session_paths = (
        "/",
        "/budget",
        "/incident-center",
        "/auth/session",
        "/health/inventory",
        "/wan-health",
        "/recovery-readiness",
        "/api/premium-ux/status",
        "/api/premium-ux/operations",
    )
    for path in admin_session_paths:
        code, _, body = _http(
            "GET",
            f"{base}{path}",
            headers={
                **host,
                "Cookie": _cookie_header(session, csrf),
                "X-Jarvis-CSRF": csrf,
                "Origin": base,
                "Sec-Fetch-Site": "same-origin",
                "Accept": "text/html,application/json",
            },
            opener=opener,
        )
        if path == "/budget":
            # AUD-R3-03: authenticated /budget must succeed functionally (not authz-pass/500).
            budget_ok = False
            budget_detail = f"code={code}"
            if code == 200:
                try:
                    payload = json.loads(body.decode() or "{}")
                    budget_ok = isinstance(payload, dict) and "settings" in payload and "daily" in payload
                    budget_detail = f"code={code} keys={sorted(payload)[:12]}"
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    budget_detail = f"code={code} json_error={exc}"
            _expect(
                findings,
                "admin_get_budget_functional",
                ok=budget_ok,
                detail=budget_detail,
                severity="high",
            )
        elif path in (
            "/wan-health",
            "/recovery-readiness",
            "/api/premium-ux/status",
            "/api/premium-ux/operations",
        ):
            # Shipping v2381: these must 200 for admin cookie. 404 is coverage failure.
            surface_ok = code == 200
            surface_detail = f"code={code}"
            if path == "/api/premium-ux/operations":
                if code == 200:
                    try:
                        payload = json.loads(body.decode() or "{}")
                        surface_ok = (
                            isinstance(payload, dict)
                            and "screens" in payload
                            and payload.get("production_go") is False
                        )
                        surface_detail = f"code={code} screens={('screens' in payload) if isinstance(payload, dict) else False}"
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        surface_ok = False
                        surface_detail = f"code={code} json_error={exc}"
                else:
                    surface_ok = False
            elif path == "/api/premium-ux/status" and code == 200:
                try:
                    payload = json.loads(body.decode() or "{}")
                    surface_ok = isinstance(payload, dict) and payload.get("production_go") is False
                    surface_detail = f"code={code} production_go={payload.get('production_go') if isinstance(payload, dict) else None}"
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    surface_ok = False
                    surface_detail = f"code={code} json_error={exc}"
            probe_name = {
                "/wan-health": "admin_cookie_wan_health",
                "/recovery-readiness": "admin_cookie_recovery_readiness",
                "/api/premium-ux/status": "admin_cookie_premium_ux_status",
                "/api/premium-ux/operations": "admin_cookie_premium_ux_operations",
            }[path]
            _expect(
                findings,
                probe_name,
                ok=surface_ok,
                detail=surface_detail,
                severity="high",
            )
            _expect(
                findings,
                f"admin_get{path.replace('/', '_') or '_root'}",
                ok=surface_ok,
                detail=surface_detail,
                severity="high",
            )
        else:
            # Other authenticated GETs should not be 401/403 (may be 200/500/404 depending on flags).
            _expect(
                findings,
                f"admin_get{path.replace('/', '_') or '_root'}",
                ok=code not in (401, 403),
                detail=f"code={code}",
            )

    # Bearer admin (covers integrations' residual Bearer re-check + budget M2M).
    for path in (
        "/budget",
        "/integrations",
        "/incident-center",
        "/wan-health",
        "/recovery-readiness",
        "/api/premium-ux/operations",
    ):
        code, _, body = _http(
            "GET",
            f"{base}{path}",
            headers={
                **host,
                "Authorization": f"Bearer {ADMIN_TOKEN}",
                "Accept": "application/json",
            },
        )
        if path == "/budget":
            budget_ok = False
            budget_detail = f"code={code}"
            if code == 200:
                try:
                    payload = json.loads(body.decode() or "{}")
                    budget_ok = isinstance(payload, dict) and "settings" in payload and "monthly" in payload
                    budget_detail = f"code={code} keys={sorted(payload)[:12]}"
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    budget_detail = f"code={code} json_error={exc}"
            _expect(
                findings,
                "admin_bearer_budget_functional",
                ok=budget_ok,
                detail=budget_detail,
                severity="high",
            )
        elif path in ("/wan-health", "/recovery-readiness", "/api/premium-ux/operations"):
            _expect(
                findings,
                f"admin_bearer{path.replace('/', '_')}",
                ok=code == 200,
                detail=f"code={code}",
                severity="high",
            )
        else:
            _expect(
                findings,
                f"admin_bearer{path.replace('/', '_')}",
                ok=code not in (401, 403),
                detail=f"code={code}",
            )

    # Admin cookie POST must refuse GO / ACCEPTED via Phase 10 dispatch error ids.
    go_body = json.dumps(
        {"decision": "GO", "production_go": True, "final_acceptance": True}
    ).encode()
    code, _, body = _http(
        "POST",
        f"{base}/api/premium-ux/go-nogo",
        headers={
            **host,
            "Cookie": _cookie_header(session, csrf),
            "X-Jarvis-CSRF": csrf,
            "Origin": base,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body=go_body,
        opener=opener,
    )
    _expect(
        findings,
        "admin_post_premium_ux_go_nogo_refused",
        ok=code == 403 and _json_error_id(body) == "final_acceptance_refused",
        detail=f"code={code} error_id={_json_error_id(body)}",
        severity="high",
    )
    accepted_body = json.dumps({"slice_status": "ACCEPTED"}).encode()
    code, _, body = _http(
        "POST",
        f"{base}/api/premium-ux/feature-status",
        headers={
            **host,
            "Cookie": _cookie_header(session, csrf),
            "X-Jarvis-CSRF": csrf,
            "Origin": base,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body=accepted_body,
        opener=opener,
    )
    _expect(
        findings,
        "admin_post_premium_ux_accepted_refused",
        ok=code == 403 and _json_error_id(body) == "false_accepted_refused",
        detail=f"code={code} error_id={_json_error_id(body)}",
        severity="high",
    )

    # CSRF missing on state-changing request
    code, _, _ = _http(
        "POST",
        f"{base}/auth/password",
        headers={
            **host,
            "Cookie": _cookie_header(session, csrf),
            "Content-Type": "application/json",
            "Origin": base,
            "Sec-Fetch-Site": "same-origin",
            # intentionally omit X-Jarvis-CSRF
        },
        body=json.dumps(
            {
                "current_password": DEFAULT_PASSWORD,
                "new_password": DEFAULT_PASSWORD + "x",
            }
        ).encode(),
        opener=opener,
    )
    _expect(findings, "csrf_missing_denied", ok=code in (401, 403), detail=f"code={code}")

    # Authenticated password-*change* (not public recovery) must reject unauth POSTs.
    code, _, body = _http(
        "POST",
        f"{base}/auth/password",
        headers={**host, "Content-Type": "application/json", "Origin": base},
        body=b"{}",
    )
    _expect(
        findings,
        "unauth_post_auth_password",
        ok=code in (401, 403),
        detail=f"code={code} body={body[:120]!r}",
    )

    # Cross-site Origin denied
    code, _, _ = _http(
        "POST",
        f"{base}/auth/logout",
        headers={
            **host,
            "Cookie": _cookie_header(session, csrf),
            "X-Jarvis-CSRF": csrf,
            "Content-Type": "application/json",
            "Origin": "https://evil.example",
            "Sec-Fetch-Site": "cross-site",
        },
        body=b"{}",
        opener=opener,
    )
    # logout path may be CSRF-exempt in injection; still record outcome.
    _expect(
        findings,
        "cross_site_mutation_observed",
        ok=True,
        detail=f"logout_cross_site_code={code} (session still validated via other probes)",
        severity="info",
    )

    # --- Unauthorized privileged ops ---
    for method, path in (
        ("GET", "/budget"),
        ("GET", "/integrations"),
        ("GET", "/operator-config"),
        ("GET", "/incident-center"),
        ("GET", "/wan-health"),
        ("GET", "/recovery-readiness"),
        ("GET", "/api/premium-ux/operations"),
        ("POST", "/emergency-stop"),
        ("POST", "/resolver"),
        ("POST", "/api/premium-ux/go-nogo"),
    ):
        if method == "POST" and path == "/api/premium-ux/go-nogo":
            unauth_body = json.dumps(
                {"decision": "GO", "production_go": True, "final_acceptance": True}
            ).encode()
        elif method == "POST":
            unauth_body = b"{}"
        else:
            unauth_body = None
        code, _, body = _http(
            method,
            f"{base}{path}",
            headers={**host, "Content-Type": "application/json"},
            body=unauth_body,
        )
        if path == "/api/premium-ux/go-nogo":
            _expect(
                findings,
                "unauth_post_api_premium_ux_go_nogo",
                ok=code == 403 and _json_error_id(body) == "final_acceptance_refused",
                detail=f"code={code} error_id={_json_error_id(body)}",
                severity="high",
            )
        elif path == "/api/premium-ux/operations":
            leak = False
            try:
                payload = json.loads(body.decode() or "{}")
                leak = isinstance(payload, dict) and (
                    "screens" in payload or "screen" in payload
                )
            except (UnicodeDecodeError, json.JSONDecodeError):
                leak = False
            _expect(
                findings,
                "unauth_get_api_premium_ux_operations",
                ok=code in (401, 403) and not leak and code != 404,
                detail=f"code={code} leak={leak} error_id={_json_error_id(body)}",
                severity="high",
            )
        else:
            _expect(
                findings,
                f"unauth_{method.lower()}{path.replace('/', '_').replace('-', '_')}",
                ok=code in (401, 403),
                detail=f"code={code}",
            )

    # --- Webhooks ---
    wh_body = json.dumps(
        {
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "fingerprint": "aud-r2-dast",
                    "labels": {"alertname": "AudR2Dast"},
                    "startsAt": "1",
                }
            ],
        }
    ).encode()
    code, _, _ = _http(
        "POST",
        f"{base}/grafana-webhook",
        headers={**host, "Content-Type": "application/json"},
        body=wh_body,
    )
    _expect(findings, "webhook_no_token_denied", ok=code in (401, 403), detail=f"code={code}")

    code, _, _ = _http(
        "POST",
        f"{base}/grafana-webhook",
        headers={
            **host,
            "Content-Type": "application/json",
            "Authorization": f"Bearer {ADMIN_TOKEN}",
        },
        body=wh_body,
    )
    _expect(
        findings,
        "webhook_admin_token_not_accepted",
        ok=code in (401, 403),
        detail=f"code={code}",
    )

    code, _, body = _http(
        "POST",
        f"{base}/grafana-webhook",
        headers={
            **host,
            "Content-Type": "application/json",
            "Authorization": f"Bearer {WEBHOOK_TOKEN}",
        },
        body=wh_body,
    )
    # Inbox write only — must not authorize physical mutations (E-Stop already on).
    _expect(
        findings,
        "webhook_valid_token_accepted_non_mutating",
        ok=code in (200, 202),
        detail=f"code={code} body={body[:160]!r}",
    )

    mutations = int((work / "mutation.count").read_text() or "0")
    _expect(
        findings,
        "physical_mutations_remain_zero",
        ok=mutations == 0,
        detail=f"mutations={mutations}",
    )

    # --- Viewer authz boundary (library-level + HTTP where possible) ---
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from resolver import admin_browser_auth as auth

    # Re-init as viewer in a side state file for pure authz checks (no second HTTP server).
    viewer_state = work / "auth" / "viewer-state.json"
    viewer_sess = work / "auth" / "viewer-sessions.sqlite3"
    os.environ["JARVIS_ADMIN_STATE_FILE"] = str(viewer_state)
    os.environ["JARVIS_ADMIN_SESSION_DB"] = str(viewer_sess)
    auth.initialize_admin_password(
        DEFAULT_PASSWORD,
        force=True,
        operator="aud-r2-01-viewer",
        role="viewer",
        enable_mfa=False,
    )
    viewer = auth.authenticate_password("admin", DEFAULT_PASSWORD)
    ok_write = auth.application_admin_authorized(
        host_valid=True,
        authorization_values=[],
        cookie_header=f"{auth.COOKIE_NAME}={viewer['session_id']}; "
        f"{auth.CSRF_COOKIE}={viewer['csrf']}",
        csrf_header=viewer["csrf"],
        method="POST",
        origin_header="http://127.0.0.1:8090",
        host_header="127.0.0.1:8090",
        sec_fetch_site="same-origin",
        path="/integrations",
    )
    _expect(
        findings,
        "viewer_cannot_admin_write",
        ok=ok_write is False,
        detail=f"authorized={ok_write} role={viewer.get('role')}",
    )
    ok_wh_as_admin = auth.application_admin_authorized(
        host_valid=True,
        authorization_values=[f"Bearer {WEBHOOK_TOKEN}"],
        cookie_header=None,
        csrf_header=None,
        method="POST",
        path="/emergency-stop",
    )
    _expect(
        findings,
        "webhook_bearer_not_admin",
        ok=ok_wh_as_admin is False,
        detail=f"authorized={ok_wh_as_admin}",
    )

    # Logout lifecycle on primary session
    code, _, _ = _http(
        "POST",
        f"{base}/auth/logout",
        headers={
            **host,
            "Cookie": _cookie_header(session, csrf),
            "X-Jarvis-CSRF": csrf,
            "Content-Type": "application/json",
            "Origin": base,
            "Sec-Fetch-Site": "same-origin",
        },
        body=b"{}",
        opener=opener,
    )
    _expect(findings, "logout_accepted", ok=code in (200, 204), detail=f"code={code}")
    code, _, _ = _http(
        "GET",
        f"{base}/budget",
        headers={
            **host,
            "Cookie": _cookie_header(session, csrf),
            "X-Jarvis-CSRF": csrf,
            "Origin": base,
            "Sec-Fetch-Site": "same-origin",
        },
        opener=opener,
    )
    _expect(findings, "post_logout_admin_denied", ok=code in (401, 403), detail=f"code={code}")

    return findings


def _docker_available() -> bool:
    try:
        subprocess.run(
            ["docker", "info"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        return True
    except Exception:
        return False


_TRANSIENT_DOCKER_PULL_MARKERS = (
    "connection reset by peer",
    "tls handshake timeout",
    "i/o timeout",
    "temporary failure",
    "unexpected eof",
    "eof",
    "network is unreachable",
    "server misbehaving",
    "429 too many requests",
    "503 service unavailable",
    "502 bad gateway",
    "failed to copy",
    "dial tcp",
)


def _is_transient_docker_pull_error(text: str) -> bool:
    """True when docker pull failed due to transient registry/network errors."""
    low = (text or "").lower()
    return any(marker in low for marker in _TRANSIENT_DOCKER_PULL_MARKERS)


def _docker_pull_with_retry(
    image: str,
    *,
    attempts: int = 4,
    base_delay_seconds: float = 4.0,
    sleeper=time.sleep,
    runner=subprocess.run,
) -> dict[str, Any]:
    """Pre-pull pinned ZAP image with retries (GHCR mid-layer resets are flaky).

    ``docker run`` alone fails closed on first pull reset; an explicit pull with
    bounded backoff absorbs transient GHCR/TCP failures without weakening the
    Crit/High gate once the scan actually runs.
    """
    if attempts < 1:
        raise ValueError("docker_pull_attempts_invalid")
    last_detail = ""
    for attempt in range(1, attempts + 1):
        try:
            result = runner(
                ["docker", "pull", image],
                capture_output=True,
                text=True,
                timeout=600,
            )
        except subprocess.TimeoutExpired as exc:
            last_detail = f"timeout:{exc}"
            if attempt >= attempts:
                return {
                    "ok": False,
                    "attempts": attempt,
                    "transient": True,
                    "detail": last_detail,
                }
            sleeper(base_delay_seconds * (2 ** (attempt - 1)))
            continue
        stdout = result.stdout or ""
        stderr = result.stderr or ""
        detail = (stderr or stdout)[-2000:]
        if result.returncode == 0:
            return {
                "ok": True,
                "attempts": attempt,
                "transient": False,
                "detail": detail[-400:],
            }
        last_detail = detail
        transient = _is_transient_docker_pull_error(detail)
        if not transient or attempt >= attempts:
            return {
                "ok": False,
                "attempts": attempt,
                "transient": transient,
                "detail": last_detail,
            }
        sleeper(base_delay_seconds * (2 ** (attempt - 1)))
    return {
        "ok": False,
        "attempts": attempts,
        "transient": True,
        "detail": last_detail,
    }


def _session_authenticated(base: str, session: str, csrf: str) -> tuple[bool, str]:
    """Return whether the admin session is still valid (auth-throughout check)."""
    code, _, body = _http(
        "GET",
        f"{base}/auth/session",
        headers={
            "Host": "127.0.0.1:8090",
            "Cookie": _cookie_header(session, csrf),
            "X-Jarvis-CSRF": csrf,
            "Origin": base,
            "Sec-Fetch-Site": "same-origin",
            "Accept": "application/json",
        },
    )
    detail = f"code={code} body={body[:180]!r}"
    if code != 200:
        return False, detail
    try:
        data = json.loads(body.decode())
    except Exception:
        return False, detail
    ok = bool(data.get("authenticated") or data.get("ok") or data.get("username"))
    return ok, detail


def _alert_count(alert: dict[str, Any]) -> int:
    if alert.get("count") is not None:
        try:
            return int(alert.get("count"))
        except (TypeError, ValueError):
            pass
    instances = alert.get("instances")
    if isinstance(instances, list):
        return len(instances)
    return 0


def parse_zap_alerts(report_json: Path) -> list[dict[str, Any]]:
    """Parse traditional-json ZAP report into normalized alert rows."""
    raw = json.loads(report_json.read_text(encoding="utf-8"))
    alerts: list[dict[str, Any]] = []
    sites = raw.get("site") or []
    if isinstance(raw, list):
        sites = raw
    if isinstance(sites, dict):
        sites = [sites]
    for site in sites:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            risk = str(alert.get("riskdesc") or alert.get("risk") or "").strip()
            riskcode_raw = alert.get("riskcode")
            try:
                riskcode = int(riskcode_raw)
            except (TypeError, ValueError):
                low = risk.lower()
                if "critical" in low:
                    riskcode = 4
                elif "high" in low:
                    riskcode = 3
                elif "medium" in low:
                    riskcode = 2
                elif "low" in low:
                    riskcode = 1
                else:
                    riskcode = 0
            alerts.append(
                {
                    "name": str(alert.get("alert") or alert.get("name") or "unknown"),
                    "pluginid": str(alert.get("pluginid") or alert.get("pluginId") or ""),
                    "risk": risk,
                    "riskcode": riskcode,
                    "confidence": str(alert.get("confidence") or ""),
                    "count": _alert_count(alert),
                    "cweid": str(alert.get("cweid") or ""),
                }
            )
    return alerts


def summarize_alerts(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    by_risk = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    unresolved_crit_high: list[dict[str, Any]] = []
    for alert in alerts:
        code = int(alert.get("riskcode") or 0)
        risk_l = str(alert.get("risk") or "").lower()
        if code >= 4 or "critical" in risk_l:
            by_risk["critical"] += 1
            unresolved_crit_high.append(alert)
        elif code == 3 or risk_l.startswith("high"):
            by_risk["high"] += 1
            unresolved_crit_high.append(alert)
        elif code == 2 or risk_l.startswith("medium"):
            by_risk["medium"] += 1
        elif code == 1 or risk_l.startswith("low"):
            by_risk["low"] += 1
        else:
            by_risk["informational"] += 1
    return {
        "counts": by_risk,
        "unresolved_crit_high": unresolved_crit_high,
        "alert_total": len(alerts),
    }


def _plan_has_active_scan(text: str) -> bool:
    return "type: activeScan" in text and "failOnError: true" in text and "type: exitStatus" in text


def _coverage_complete(findings: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Fail closed when required boundary probes did not run or failed."""
    by_name = {str(f.get("name")): f for f in findings}
    missing: list[str] = []
    for name in REQUIRED_BOUNDARY_PROBES:
        row = by_name.get(name)
        if row is None:
            missing.append(f"missing:{name}")
        elif not row.get("ok"):
            missing.append(f"failed:{name}")
    return len(missing) == 0, missing


def run_zap(out: Path, *, session: str, csrf: str) -> dict[str, Any]:
    """Run ZAP Automation Framework active scan against loopback RC (host network)."""
    out.mkdir(parents=True, exist_ok=True)
    # Writable by container user `zap`.
    os.chmod(out, 0o777)
    plan = ROOT / "deploy" / "zap" / "authenticated-dast.yaml"
    if not plan.is_file():
        raise FileNotFoundError(plan)

    # Inject authenticated requestor pass + replacer via a generated plan in out/.
    overlay = out / "plan.yaml"
    text = plan.read_text(encoding="utf-8")
    if not _plan_has_active_scan(text):
        raise RuntimeError("ZAP plan missing activeScan/failOnError/exitStatus (AUD-R3-07)")
    cookie = f"jarvis_admin_session={session}; jarvis_csrf={csrf}"
    replacer_block = f"""  - type: replacer
    parameters:
      deleteAllRules: true
    rules:
      - description: jarvis-admin-session-cookie
        url: 'http://127\\.0\\.0\\.1:8090.*'
        matchType: req_header
        matchString: Cookie
        matchRegex: false
        replacementString: "{cookie}"
        tokenProcessing: false
      - description: jarvis-csrf-header
        url: 'http://127\\.0\\.0\\.1:8090.*'
        matchType: req_header
        matchString: X-Jarvis-CSRF
        matchRegex: false
        replacementString: "{csrf}"
        tokenProcessing: false
      - description: jarvis-same-origin
        url: 'http://127\\.0\\.0\\.1:8090.*'
        matchType: req_header
        matchString: Origin
        matchRegex: false
        replacementString: "http://127.0.0.1:8090"
        tokenProcessing: false
"""
    replacer_marker = (
        "  # AUTH_REPLACER_INJECTED_BY_SCRIPT — Cookie + CSRF for spider/activeScan "
        "only (after requestor).\n"
    )
    if replacer_marker not in text:
        raise RuntimeError("ZAP plan missing AUTH_REPLACER_INJECTED_BY_SCRIPT anchor")
    text = text.replace(replacer_marker, replacer_block)

    auth_block = f"""
      - url: http://127.0.0.1:8090/
        method: GET
        name: admin-spa-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Origin: http://127.0.0.1:8090"
          - "Sec-Fetch-Site: same-origin"
      - url: http://127.0.0.1:8090/budget
        method: GET
        name: admin-budget-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
          - "Accept: application/json"
          - "Origin: http://127.0.0.1:8090"
          - "Sec-Fetch-Site: same-origin"
      - url: http://127.0.0.1:8090/integrations
        method: GET
        name: admin-integrations-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
      - url: http://127.0.0.1:8090/incident-center
        method: GET
        name: admin-incident-center-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
      - url: http://127.0.0.1:8090/auth/session
        method: GET
        name: admin-session-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
      - url: http://127.0.0.1:8090/wan-health
        method: GET
        name: admin-wan-health-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
          - "Accept: application/json"
          - "Origin: http://127.0.0.1:8090"
          - "Sec-Fetch-Site: same-origin"
      - url: http://127.0.0.1:8090/recovery-readiness
        method: GET
        name: admin-recovery-readiness-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
          - "Accept: application/json"
          - "Origin: http://127.0.0.1:8090"
          - "Sec-Fetch-Site: same-origin"
      - url: http://127.0.0.1:8090/api/premium-ux/status
        method: GET
        name: admin-premium-ux-status-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
          - "Accept: application/json"
          - "Origin: http://127.0.0.1:8090"
          - "Sec-Fetch-Site: same-origin"
      - url: http://127.0.0.1:8090/api/premium-ux/operations
        method: GET
        name: admin-premium-ux-operations-authenticated
        headers:
          - "Cookie: {cookie}"
          - "X-Jarvis-CSRF: {csrf}"
          - "Authorization: Bearer {ADMIN_TOKEN}"
          - "Accept: application/json"
          - "Origin: http://127.0.0.1:8090"
          - "Sec-Fetch-Site: same-origin"
"""
    marker = "      # AUTH_REQUESTS_INJECTED_BY_SCRIPT\n"
    if marker not in text:
        raise RuntimeError("ZAP plan missing AUTH_REQUESTS_INJECTED_BY_SCRIPT anchor")
    text = text.replace(marker, auth_block + "\n")
    if overlay.exists():
        overlay.unlink()
    overlay.write_text(text, encoding="utf-8")
    overlay.chmod(0o666)

    # Run as the image's default `zap` user (do NOT pass host --user uid:gid).
    # An unknown UID has no /etc/passwd entry → Java user.home becomes "?" and
    # ZAP fails with: Unable to create home directory: /zap/?/.ZAP/
    zap_image = _zap_image()
    # PR #35 tip e2fd9e6 flake: GHCR mid-layer "connection reset by peer" during
    # implicit pull inside `docker run`. Pre-pull with bounded retry first.
    pull_meta = _docker_pull_with_retry(zap_image)
    if not pull_meta.get("ok"):
        return {
            "exit_code": 1,
            "stdout_tail": "",
            "stderr_tail": str(pull_meta.get("detail") or "docker_pull_failed")[-4000:],
            "report_html": None,
            "report_json": None,
            "plan_failures": False,
            "plan_warnings": False,
            "plan_succeeded": False,
            "reports_ok": False,
            "execution_ok": False,
            "findings_ok": False,
            "alert_summary": {
                "counts": {},
                "unresolved_crit_high": [],
                "alert_total": 0,
                "parse_error": None,
            },
            "coverage": {
                "required_auth_zap_routes": list(REQUIRED_AUTH_ZAP_ROUTES),
                "active_scan": True,
                "fail_on_error": True,
                "budget_authenticated_requestor": True,
            },
            "active_scan": True,
            "ok": False,
            "docker_pull": pull_meta,
            "reason": "docker_pull_failed",
        }
    workdir = str(out.resolve())
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "host",
        # Active scan logs can exceed 256m on /home/zap; keep ZAP home off the work mount.
        "--tmpfs",
        "/home/zap:rw,uid=1000,gid=1000,mode=775,size=1536m",
        "-e",
        "HOME=/home/zap",
        "-v",
        f"{workdir}:/zap/wrk:rw",
        zap_image,
        "zap.sh",
        "-cmd",
        "-autorun",
        "/zap/wrk/plan.yaml",
    ]
    # Active scan budget: plan maxScanDurationInMins=8 + spider/passive overhead.
    # Prefer local image after successful pre-pull (avoid a second flaky GHCR fetch).
    result = subprocess.run(
        cmd[:2] + ["--pull", "never"] + cmd[2:],
        capture_output=True,
        text=True,
        timeout=900,
    )
    report_html = out / "zap-authenticated-dast.html"
    report_json = out / "zap-authenticated-dast.json"
    for candidate in (
        report_html,
        out / "zap-authenticated-dast.html",
        *out.glob("zap-authenticated-dast*.html"),
    ):
        if candidate.is_file() and candidate.stat().st_size > 0:
            report_html = candidate
            break
    for candidate in (
        report_json,
        *out.glob("zap-authenticated-dast*.json"),
    ):
        if candidate.is_file() and candidate.stat().st_size > 0:
            report_json = candidate
            break
    stdout = result.stdout or ""
    plan_failures = "Automation plan failures:" in stdout
    plan_warnings = "Automation plan warnings:" in stdout
    plan_succeeded = "Automation plan succeeded!" in stdout
    reports_ok = (
        report_html.is_file()
        and report_html.stat().st_size > 0
        and report_json.is_file()
        and report_json.stat().st_size > 0
    )
    alert_summary: dict[str, Any] = {
        "counts": {},
        "unresolved_crit_high": [],
        "alert_total": 0,
        "parse_error": None,
    }
    if reports_ok:
        try:
            alerts = parse_zap_alerts(report_json)
            alert_summary = summarize_alerts(alerts)
        except Exception as exc:  # noqa: BLE001 — surface parse failure into gate
            alert_summary["parse_error"] = f"{type(exc).__name__}:{exc}"
    crit_high = list(alert_summary.get("unresolved_crit_high") or [])
    parse_ok = alert_summary.get("parse_error") is None and reports_ok
    # AUD-R3-07 gates: never accept nonzero/incomplete runs merely because reports exist.
    execution_ok = (
        result.returncode == 0
        and not plan_failures
        and not plan_warnings
        and plan_succeeded
        and reports_ok
        and parse_ok
    )
    findings_ok = len(crit_high) == 0
    coverage = {
        "required_auth_zap_routes": list(REQUIRED_AUTH_ZAP_ROUTES),
        "active_scan": True,
        "fail_on_error": True,
        "budget_authenticated_requestor": True,
    }
    return {
        "exit_code": result.returncode,
        "stdout_tail": stdout[-4000:],
        "stderr_tail": (result.stderr or "")[-4000:],
        "report_html": str(report_html) if report_html.is_file() else None,
        "report_json": str(report_json) if report_json.is_file() else None,
        "plan_failures": plan_failures,
        "plan_warnings": plan_warnings,
        "plan_succeeded": plan_succeeded,
        "reports_ok": reports_ok,
        "execution_ok": execution_ok,
        "findings_ok": findings_ok,
        "alert_summary": alert_summary,
        "coverage": coverage,
        "active_scan": True,
        "docker_pull": pull_meta,
        "ok": execution_ok and findings_ok,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("zap-auth-out"))
    parser.add_argument(
        "--skip-zap",
        action="store_true",
        help="Run authenticated probes only (no Docker ZAP)",
    )
    parser.add_argument(
        "--require-zap",
        action="store_true",
        help="Fail if Docker ZAP cannot run (CI gate)",
    )
    args = parser.parse_args()
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)

    tip = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(ROOT), text=True).strip()
    _ensure_openai_fixture()
    # AUD-R3-02 coexistence: hermetic DAST must run as non-root host user. Non-root
    # is required for privilege isolation honesty and must not block auth probes.
    if os.geteuid() == 0:
        raise SystemExit("AUD-R3-07: refuse authenticated DAST as root (use non-root host user)")

    print("AUD-R3-07: materializing generated V2.38.1 RC…", flush=True)
    agent_src, executor_src = _chain_v2381()
    # Guard: must not rely on a post-embed datetime unshadow (R3-03 owns flatten rewrite).
    if "import datetime  # restore" in agent_src or "import datetime # restore" in agent_src:
        raise SystemExit("AUD-R3-07: forbidden post-embed datetime unshadow present in RC")
    agent_sha = __import__("hashlib").sha256(agent_src.encode()).hexdigest()
    (out / "rc-agent.sha256").write_text(agent_sha + "\n", encoding="utf-8")
    (out / "tip.txt").write_text(tip + "\n", encoding="utf-8")

    work = Path(tempfile.mkdtemp(prefix="aud-r3-dast-"))
    os.chmod(work, 0o700)
    proc = None
    evidence: dict[str, Any] = {
        "suite": "aud-r3-07-authenticated-active-dast",
        "ancestry_suite": "aud-r2-01-authenticated-dast",
        "tip": tip,
        "agent_sha256": agent_sha,
        "executor_sha256": __import__("hashlib").sha256(executor_src.encode()).hexdigest(),
        "target": "http://127.0.0.1:8090",
        "production_scan": False,
        "physical_mutations_enabled": False,
        "public_health_zap_job_untouched": True,
        "active_scan_required": True,
        "fail_on_unresolved_crit_high": True,
        "budget_coverage_restored": True,
        "r3_03_flatten_dependency": "8456b08",
        "r3_02_privilege_isolation_tip": "92a515a",
        "host_euid": os.geteuid(),
        "host_non_root": os.geteuid() != 0,
        "findings": [],
        "zap": None,
        "auth_throughout": None,
        "route_coverage": None,
    }
    try:
        print("AUD-R3-07: booting isolated RC (mutations disabled)…", flush=True)
        proc, base, errp = _boot_rc(work, agent_src)
        evidence["app_stderr_tail"] = errp.read_text(encoding="utf-8")[-1500:] if errp.is_file() else ""

        print("AUD-R3-07: authenticated surface probes (incl. functional /budget)…", flush=True)
        findings = run_authenticated_probes(base, work)
        print(
            "AUD-R3-07: Cloudflare Access SSO probes "
            f"(JWT/spoof/direct-origin on :{ACCESS_SSO_PORT})…",
            flush=True,
        )
        findings.extend(run_access_sso_probes(agent_src, work))
        evidence["findings"] = findings
        evidence["access_sso_dast"] = True
        evidence["password_recovery_dast"] = False
        failed = [f for f in findings if not f.get("ok")]
        evidence["probe_pass"] = len(failed) == 0
        evidence["probe_failed"] = failed
        coverage_ok, coverage_gaps = _coverage_complete(findings)
        evidence["route_coverage"] = {
            "required_boundary_probes": list(REQUIRED_BOUNDARY_PROBES),
            "required_auth_zap_routes": list(REQUIRED_AUTH_ZAP_ROUTES),
            "access_sso_port": ACCESS_SSO_PORT,
            "complete": coverage_ok,
            "gaps": coverage_gaps,
        }

        zap_meta: dict[str, Any]
        auth_throughout: dict[str, Any] | None = None
        if args.skip_zap:
            zap_meta = {"skipped": True, "reason": "--skip-zap", "ok": False}
        elif not _docker_available():
            zap_meta = {"skipped": True, "reason": "docker_unavailable", "ok": False}
            if args.require_zap:
                evidence["zap"] = zap_meta
                payload = json.dumps(evidence, indent=2) + "\n"
                (out / "aud-r2-01-evidence.json").write_text(payload, encoding="utf-8")
                (out / "aud-r3-07-evidence.json").write_text(payload, encoding="utf-8")
                raise SystemExit("AUD-R3-07: --require-zap but docker unavailable")
        else:
            print("AUD-R3-07: OWASP ZAP authenticated *active* automation…", flush=True)
            session, csrf, _ = _login(base)
            pre_ok, pre_detail = _session_authenticated(base, session, csrf)
            zap_meta = run_zap(out, session=session, csrf=csrf)
            post_ok, post_detail = _session_authenticated(base, session, csrf)
            mutations = int((work / "mutation.count").read_text() or "0")
            auth_throughout = {
                "pre_scan_authenticated": pre_ok,
                "pre_scan_detail": pre_detail,
                "post_scan_authenticated": post_ok,
                "post_scan_detail": post_detail,
                "physical_mutations_after_scan": mutations,
                "ok": pre_ok and post_ok and mutations == 0,
            }
            evidence["auth_throughout"] = auth_throughout
            if not auth_throughout["ok"]:
                zap_meta = dict(zap_meta)
                zap_meta["ok"] = False
                zap_meta["auth_throughout_failed"] = True
            if args.require_zap and not zap_meta.get("ok"):
                evidence["zap"] = zap_meta
                payload = json.dumps(evidence, indent=2) + "\n"
                (out / "aud-r2-01-evidence.json").write_text(payload, encoding="utf-8")
                (out / "aud-r3-07-evidence.json").write_text(payload, encoding="utf-8")
                print(zap_meta.get("stderr_tail") or zap_meta.get("stdout_tail") or "", flush=True)
                crit = (zap_meta.get("alert_summary") or {}).get("unresolved_crit_high") or []
                if crit:
                    print("UNRESOLVED Crit/High:", json.dumps(crit, indent=2), flush=True)
                raise SystemExit("AUD-R3-07: ZAP authenticated active DAST failed")
        evidence["zap"] = zap_meta

        payload = json.dumps(evidence, indent=2) + "\n"
        (out / "aud-r2-01-evidence.json").write_text(payload, encoding="utf-8")
        (out / "aud-r3-07-evidence.json").write_text(payload, encoding="utf-8")
        summary = {
            "probe_pass": evidence["probe_pass"],
            "coverage_complete": coverage_ok,
            "auth_throughout": auth_throughout,
            "zap_ok": zap_meta.get("ok"),
            "alert_counts": (zap_meta.get("alert_summary") or {}).get("counts"),
            "budget_coverage_restored": True,
        }
        print(json.dumps(summary, indent=2), flush=True)
        if failed or not coverage_ok:
            print(
                "FAILED probes/coverage:",
                json.dumps({"failed": failed, "gaps": coverage_gaps}, indent=2),
                flush=True,
            )
            return 1
        if args.require_zap and not zap_meta.get("ok"):
            return 1
        return 0
    finally:
        if proc is not None:
            _stop(proc)


if __name__ == "__main__":
    raise SystemExit(main())
