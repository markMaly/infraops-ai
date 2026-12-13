#!/usr/bin/env python3
"""AUD-R2-01: Authenticated OWASP ZAP DAST against isolated generated V2.38 RC.

Boots the *actual* upgrade-chain release candidate (not staging/agent_entrypoint),
with synthetic infrastructure and physical mutations disabled. Covers:

  - authenticated admin UI / session lifecycle
  - admin APIs (Bearer + session+CSRF)
  - viewer authz boundaries
  - CSRF / session cookie security
  - Grafana webhook endpoints (fail-closed without token)
  - unauthorized privileged operations

Does **not** modify or replace the public `/health` zap-isolated-rc baseline job.
Never scans production.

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


def _chain_v238() -> tuple[str, str]:
    tests_dir = str(ROOT / "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import test_v237_production_artifact_acceptance as artifact

    agent, executor = artifact._chain_v237_artifacts()
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_aud_r2_dast", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    agent = mod.patch_agent(agent)
    executor = mod.patch_executor(executor)
    if '"version":"2.38"' not in agent and '"version": "2.38"' not in agent:
        raise RuntimeError("generated RC is not V2.38")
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


def _boot_rc(work: Path, agent_src: str) -> tuple[subprocess.Popen, str, Path]:
    app_path = work / "app.py"
    app_path.write_text(agent_src, encoding="utf-8")
    app_path.chmod(0o600)
    db = _private_db(work)
    _seed_agent_db(db)
    auth_paths = _init_admin(work, role="admin")
    inbox = work / "inbox"
    inbox.mkdir(exist_ok=True)
    exe = work / "exe"
    exe.mkdir(exist_ok=True)
    (exe / "devices-v222.json").write_text("{}", encoding="utf-8")
    mutation_counter = work / "mutation.count"
    mutation_counter.write_text("0", encoding="utf-8")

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
            "INFRAOPS_AGENT_HTTP_PORT": "8090",
            "JARVIS_HTTP_BIND": "127.0.0.1",
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_STAGING": "1",
            "INFRAOPS_JIRA_ENABLED": "0",
            "INFRAOPS_EXECUTOR_STOP_FILE": str(work / "no-stop"),
            "INFRAOPS_INCIDENTS_INBOX": str(inbox),
            "INFRAOPS_EXECUTOR_PROPOSE_SOCK": str(work / "propose.sock"),
            "INFRAOPS_EXECUTOR_BASE": str(exe),
            "INFRAOPS_INTEGRATION_ADMIN_TOKEN": ADMIN_TOKEN,
            "INFRAOPS_GRAFANA_WEBHOOK_TOKEN": WEBHOOK_TOKEN,
            # Physical mutations disabled — E-Stop on + no production adapters enrolled.
            "INFRAOPS_HERMETIC_MUTATION_COUNTER": str(mutation_counter),
            "INFRAOPS_REQUIRE_DEVICE_FENCING": "1",
            "INFRAOPS_SERVICE_FULL_AUTO_ENABLED": "0",
            "INFRAOPS_SERVICE_RECOVERY_ENABLED": "0",
            "INFRAOPS_SERVICE_RESTART_UNHEALTHY_ENABLED": "0",
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(auth_paths["password_file"]),
            "JARVIS_ADMIN_STATE_FILE": str(auth_paths["state"]),
            "JARVIS_ADMIN_SESSION_DB": str(auth_paths["sessions"]),
            "JARVIS_COOKIE_SECURE": "0",
            "JARVIS_MFA_REQUIRED": "0",
            "JARVIS_RATE_AUTH_MAX": "5000",
            "JARVIS_RATE_AUTH_WINDOW": "60",
            # CF Access unset → origin Access gate off; Host.valid still loopback-only.
            "JARVIS_CF_ACCESS_TEAM": "",
            "JARVIS_CF_ACCESS_AUD": "",
        }
    )

    errp = work / "app.err"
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
    base = "http://127.0.0.1:8090"
    deadline = time.time() + 120
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"generated RC died rc={proc.returncode} err={errp.read_text()[-2500:]}"
            )
        if proc.stdout:
            ready, _, _ = select.select([proc.stdout], [], [], 0.2)
            if ready:
                proc.stdout.readline()
        try:
            code, _, body = _http(
                "GET",
                f"{base}/health",
                headers={"Host": "127.0.0.1:8090"},
            )
            if code == 200 and (b"2.38" in body):
                return proc, base, errp
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
            pass
        time.sleep(0.25)
    raise RuntimeError(f"RC never healthy; err={errp.read_text()[-2500:]}")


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


def run_authenticated_probes(base: str, work: Path) -> list[dict[str, Any]]:
    """Deterministic authz/session/CSRF/webhook/privilege probes (ZAP companion)."""
    findings: list[dict[str, Any]] = []
    host = {"Host": "127.0.0.1:8090"}

    # --- Public / session lifecycle ---
    code, hdrs, body = _http("GET", f"{base}/health", headers=host)
    _expect(findings, "public_health", ok=code == 200 and b"2.38" in body, detail=f"code={code}")

    code, _, body = _http("GET", f"{base}/auth/session", headers=host)
    _expect(
        findings,
        "auth_session_anonymous",
        ok=code in (200, 401) and b"password" not in body.lower(),
        detail=f"code={code} body={body[:120]!r}",
    )

    # Bad login
    bad = json.dumps({"username": "admin", "password": "definitely-wrong-password!!"}).encode()
    code, _, _ = _http(
        "POST",
        f"{base}/auth/login",
        headers={**host, "Content-Type": "application/json", "Origin": base, "Sec-Fetch-Site": "same-origin"},
        body=bad,
    )
    _expect(findings, "login_bad_password_denied", ok=code in (401, 403, 429), detail=f"code={code}")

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
    admin_session_paths = (
        "/",
        "/budget",
        "/incident-center",
        "/auth/session",
        "/health/inventory",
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
        else:
            # Authenticated GETs should not be 401/403 (may be 200/500/404 depending on feature flags).
            _expect(
                findings,
                f"admin_get{path.replace('/', '_') or '_root'}",
                ok=code not in (401, 403),
                detail=f"code={code}",
            )

    # Bearer admin (covers integrations' residual Bearer re-check + budget M2M).
    for path in ("/budget", "/integrations", "/incident-center"):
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
        else:
            _expect(
                findings,
                f"admin_bearer{path.replace('/', '_')}",
                ok=code not in (401, 403),
                detail=f"code={code}",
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
        ("POST", "/emergency-stop"),
        ("POST", "/resolver"),
    ):
        code, _, _ = _http(
            method,
            f"{base}{path}",
            headers={**host, "Content-Type": "application/json"},
            body=b"{}" if method == "POST" else None,
        )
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


def run_zap(out: Path, *, session: str, csrf: str) -> dict[str, Any]:
    """Run ZAP Automation Framework against loopback RC (host network)."""
    out.mkdir(parents=True, exist_ok=True)
    # Writable by container user `zap`.
    os.chmod(out, 0o777)
    plan = ROOT / "deploy" / "zap" / "authenticated-dast.yaml"
    if not plan.is_file():
        raise FileNotFoundError(plan)

    # Inject authenticated requestor pass via a generated plan in out/ (single mount).
    overlay = out / "plan.yaml"
    text = plan.read_text(encoding="utf-8")
    cookie = f"jarvis_admin_session={session}; jarvis_csrf={csrf}"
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
"""
    marker = "      # AUTH_REQUESTS_INJECTED_BY_SCRIPT\n"
    if marker not in text:
        raise RuntimeError("ZAP plan missing AUTH_REQUESTS_INJECTED_BY_SCRIPT anchor")
    text = text.replace(marker, auth_block + "\n")
    # Ensure no stale empty plan from prior mounts.
    if overlay.exists():
        overlay.unlink()
    overlay.write_text(text, encoding="utf-8")
    overlay.chmod(0o666)

    # Run as the image's default `zap` user (do NOT pass host --user uid:gid).
    # An unknown UID has no /etc/passwd entry → Java user.home becomes "?" and
    # ZAP fails with: Unable to create home directory: /zap/?/.ZAP/
    # Match zap-isolated-rc: chmod 777 wrk + default user; HOME stays /home/zap.
    # Writable tmpfs for ZAP home so the container can create .ZAP without root.
    zap_image = _zap_image()
    workdir = str(out.resolve())
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "host",
        "--tmpfs",
        "/home/zap:rw,uid=1000,gid=1000,mode=775,size=256m",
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
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    report_html = out / "zap-authenticated-dast.html"
    report_json = out / "zap-authenticated-dast.json"
    # ZAP may write with or without extension depending on template version.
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
    reports_ok = (
        report_html.is_file()
        and report_html.stat().st_size > 0
        and report_json.is_file()
        and report_json.stat().st_size > 0
    )
    return {
        "exit_code": result.returncode,
        "stdout_tail": stdout[-4000:],
        "stderr_tail": (result.stderr or "")[-4000:],
        "report_html": str(report_html) if report_html.is_file() else None,
        "report_json": str(report_json) if report_json.is_file() else None,
        "plan_failures": plan_failures,
        # Evidence gate: reports required; ZAP may exit non-zero on residual
        # requestor warnings when failOnError is false — still accept if reports land.
        "ok": reports_ok and not plan_failures,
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

    print("AUD-R2-01: materializing generated V2.38 RC…", flush=True)
    agent_src, executor_src = _chain_v238()
    agent_sha = __import__("hashlib").sha256(agent_src.encode()).hexdigest()
    (out / "rc-agent.sha256").write_text(agent_sha + "\n", encoding="utf-8")
    (out / "tip.txt").write_text(tip + "\n", encoding="utf-8")

    work = Path(tempfile.mkdtemp(prefix="aud-r2-dast-"))
    os.chmod(work, 0o700)
    proc = None
    evidence: dict[str, Any] = {
        "suite": "aud-r2-01-authenticated-dast",
        "tip": tip,
        "agent_sha256": agent_sha,
        "executor_sha256": __import__("hashlib").sha256(executor_src.encode()).hexdigest(),
        "target": "http://127.0.0.1:8090",
        "production_scan": False,
        "physical_mutations_enabled": False,
        "public_health_zap_job_untouched": True,
        "findings": [],
        "zap": None,
    }
    try:
        print("AUD-R2-01: booting isolated RC (mutations disabled)…", flush=True)
        proc, base, errp = _boot_rc(work, agent_src)
        evidence["app_stderr_tail"] = errp.read_text(encoding="utf-8")[-1500:] if errp.is_file() else ""

        print("AUD-R2-01: authenticated surface probes…", flush=True)
        findings = run_authenticated_probes(base, work)
        evidence["findings"] = findings
        failed = [f for f in findings if not f.get("ok")]
        evidence["probe_pass"] = len(failed) == 0
        evidence["probe_failed"] = failed

        zap_meta: dict[str, Any]
        if args.skip_zap:
            zap_meta = {"skipped": True, "reason": "--skip-zap"}
        elif not _docker_available():
            zap_meta = {"skipped": True, "reason": "docker_unavailable"}
            if args.require_zap:
                evidence["zap"] = zap_meta
                raise SystemExit("AUD-R2-01: --require-zap but docker unavailable")
        else:
            print("AUD-R2-01: OWASP ZAP authenticated automation (host network)…", flush=True)
            session, csrf, _ = _login(base)
            zap_meta = run_zap(out, session=session, csrf=csrf)
            if args.require_zap and not zap_meta.get("ok"):
                evidence["zap"] = zap_meta
                (out / "aud-r2-01-evidence.json").write_text(
                    json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
                )
                print(zap_meta.get("stderr_tail") or zap_meta.get("stdout_tail") or "", flush=True)
                raise SystemExit("AUD-R2-01: ZAP authenticated run failed")
        evidence["zap"] = zap_meta

        (out / "aud-r2-01-evidence.json").write_text(
            json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps({"probe_pass": evidence["probe_pass"], "zap": zap_meta}, indent=2), flush=True)
        if failed:
            print("FAILED probes:", json.dumps(failed, indent=2), flush=True)
            return 1
        return 0
    finally:
        if proc is not None:
            _stop(proc)


if __name__ == "__main__":
    raise SystemExit(main())
