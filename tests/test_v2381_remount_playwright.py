"""FIX-116/119/120 — Playwright browser E2E for V2.38.1 remount JARVIS.

FIX-119: strict auth acceptance (authenticated=true + expected role).
FIX-120: page-specific navigation, settings interactions, API/JS checks, mobile overflow.

Requires ``INFRAOPS_PLAYWRIGHT=1`` and Chromium (CI job installs deps).
"""
from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("INFRAOPS_PLAYWRIGHT") == "1"
SHOT_DIR = Path(
    os.environ.get(
        "INFRAOPS_V2381_PLAYWRIGHT_SHOTS",
        "/opt/cursor/artifacts/v2381-remount-playwright",
    )
)

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None
    expect = None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(team: str, aud: str, *, email: str, sub: str) -> tuple[dict, str]:
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    kid = "v2381-pw-kid"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = {"alg": "RS256", "kid": kid}
    claims = {
        "aud": aud,
        "iss": f"https://{team}.cloudflareaccess.com",
        "exp": now + 600,
        "iat": now,
        "email": email,
        "sub": sub,
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    return {"keys": [jwk]}, f"{h}.{p}.{_b64url(sig)}"


def _severe_console(errors: list[str]) -> list[str]:
    """Ignore expected lab noise (favicon, degraded upstream 503/403, SW 401)."""
    out: list[str] = []
    for err in errors:
        low = err.lower()
        if "favicon" in low:
            continue
        if "failed to load resource" in low and any(
            code in low for code in ("503", "403", "401", "404")
        ):
            continue
        if "bad http response code (401)" in low:
            continue
        out.append(err)
    return out


@unittest.skipUnless(
    ENABLED and sync_playwright is not None,
    "set INFRAOPS_PLAYWRIGHT=1 and install requirements-ui-e2e.txt",
)
class V2381RemountPlaywrightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        runtime = Path(
            os.environ.get("INFRAOPS_V2381_RUNTIME_DIR") or (ROOT / "build" / "v2381-runtime")
        )
        if not (runtime / "app.py").is_file():
            subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / "v2381_materialize_runtime.py"),
                 "--out", str(runtime)],
                check=True,
                cwd=str(ROOT),
            )
        cls._tmp = tempfile.TemporaryDirectory(prefix="v2381-pw-")
        tmp = Path(cls._tmp.name)
        db = tmp / "history.db"
        fixture = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"
        import sqlite3

        with sqlite3.connect(str(db)) as conn:
            conn.executescript(fixture.read_text(encoding="utf-8"))
        team, aud = "v2381-pw", "aud-v2381-pw"
        # Shared JWKS: mint admin JWT first, then re-sign viewer with same key material
        # by regenerating once and writing both tokens from two keypairs is wrong for
        # one JWKS file — use one keypair and two claim sets.
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        pub = key.public_key().public_numbers()

        def _int_b64(n: int) -> str:
            length = (n.bit_length() + 7) // 8
            return _b64url(n.to_bytes(length, "big"))

        kid = "v2381-pw-kid"
        jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}

        def _token(email: str, sub: str) -> str:
            now = int(time.time())
            header = {"alg": "RS256", "kid": kid}
            claims = {
                "aud": aud,
                "iss": f"https://{team}.cloudflareaccess.com",
                "exp": now + 600,
                "iat": now,
                "email": email,
                "sub": sub,
            }
            h = _b64url(json.dumps(header, separators=(",", ":")).encode())
            p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
            signed = f"{h}.{p}".encode("ascii")
            sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
            return f"{h}.{p}.{_b64url(sig)}"

        jwks = {"keys": [jwk]}
        cls.admin_token = _token("operator@example.com", "v2381-playwright")
        cls.viewer_token = _token("viewer@example.com", "v2381-viewer")
        jwks_path = tmp / "certs.json"
        jwks_path.write_text(json.dumps(jwks), encoding="utf-8")
        session_db = tmp / "jarvis-admin-sessions.sqlite3"
        state_file = tmp / "jarvis-admin-auth.json"
        cls.port = _free_port()
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": str(ROOT),
                "JARVIS_HTTP_BIND": "127.0.0.1",
                "INFRAOPS_AGENT_HTTP_PORT": str(cls.port),
                "INFRAOPS_AGENT_DATABASE": str(db),
                "INFRAOPS_AGENT_STOP_DATABASE": str(db),
                "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
                "INFRAOPS_OPERATING_MODE": "shadow",
                "INFRAOPS_DEPLOYMENT": "production",
                "INFRAOPS_AGENT_DATABASE_UID": str(os.getuid()),
                "INFRAOPS_V2381_RUNTIME_DIR": str(runtime),
                "INFRAOPS_V2381_PLAYWRIGHT_SHOTS": str(SHOT_DIR),
                "INFRAOPS_P10_PLAYWRIGHT_EVIDENCE": str(SHOT_DIR / "premium-ux-evidence.json"),
                "OPENAI_MODEL": "gpt-test",
                "JARVIS_ADMIN_SESSION_DB": str(session_db),
                "JARVIS_ADMIN_STATE_FILE": str(state_file),
                "JARVIS_CF_ACCESS_TEAM": team,
                "JARVIS_CF_ACCESS_AUD": aud,
                "JARVIS_CF_ACCESS_JWKS_FILE": str(jwks_path),
                "JARVIS_CF_ACCESS_SSO": "1",
                "JARVIS_CF_ACCESS_ROLE_MAP": (
                    "operator@example.com:admin,"
                    "viewer@example.com:viewer,"
                    "sub:v2381-playwright:admin,"
                    "sub:v2381-viewer:viewer"
                ),
            }
        )
        cls.proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "resolver.bootstrap.agent_main"],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.5):
                    break
            except OSError:
                if cls.proc.poll() is not None:
                    out = cls.proc.stdout.read() if cls.proc.stdout else ""
                    raise RuntimeError(f"agent_main exited: {cls.proc.returncode}\n{out}")
                time.sleep(0.2)
        else:
            raise RuntimeError("agent_main not listening")
        cls.base = f"http://127.0.0.1:{cls.port}"
        SHOT_DIR.mkdir(parents=True, exist_ok=True)
        cls._pw = sync_playwright().start()
        cls.browser = cls._pw.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )

    @classmethod
    def tearDownClass(cls):
        try:
            cls.browser.close()
            cls._pw.stop()
        finally:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=8)
            if cls.proc.stdout:
                cls.proc.stdout.close()
            cls._tmp.cleanup()

    def _new_context(self, *, token: str | None, mobile: bool = False):
        kwargs: dict = {
            "color_scheme": "dark",
        }
        if mobile:
            kwargs.update(
                {
                    "viewport": {"width": 390, "height": 844},
                    "is_mobile": True,
                    "has_touch": True,
                }
            )
        else:
            kwargs["viewport"] = {"width": 1280, "height": 900}
        if token:
            kwargs["extra_http_headers"] = {"Cf-Access-Jwt-Assertion": token}
        context = self.browser.new_context(**kwargs)
        page = context.new_page()
        errors: list[str] = []
        page.on(
            "console",
            lambda msg: errors.append(msg.text) if msg.type == "error" else None,
        )
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        return context, page, errors

    def _shot(self, page, name: str):
        path = SHOT_DIR / f"{name}.png"
        page.screenshot(path=str(path), full_page=False)
        self.assertGreater(path.stat().st_size, 800)

    def _assert_strict_session(self, body: dict, *, authenticated: bool, role: str | None):
        """FIX-119: require explicit authenticated=true and role; never treat missing error as success."""
        self.assertIn("authenticated", body)
        self.assertIs(body.get("authenticated"), authenticated)
        if authenticated:
            self.assertIn("role", body)
            self.assertEqual(body.get("role"), role)
            # Success is authenticated+role — missing/empty error alone is not acceptance.
            self.assertIs(body["authenticated"], True)
            self.assertEqual(body["role"], role)
        else:
            self.assertIs(body["authenticated"], False)
            self.assertNotEqual(body.get("role"), "admin")

    def test_01_auth_anonymous_viewer_admin(self):
        # Anonymous — no Access JWT.
        anon_ctx, anon_page, _ = self._new_context(token=None)
        try:
            sess = anon_page.request.get(f"{self.base}/auth/session")
            self.assertIn(sess.status, (200, 401, 403))
            ctype = (sess.headers.get("content-type") or "").lower()
            self.assertIn("json", ctype)
            body = sess.json()
            # FIX-119: denial or authenticated=false — never treat missing error as success.
            self.assertNotEqual(body.get("authenticated"), True)
            self.assertNotEqual(body.get("role"), "admin")
            if sess.status == 200:
                self._assert_strict_session(body, authenticated=False, role=None)
            else:
                self.assertIn(
                    body.get("error"),
                    (
                        "cloudflare_access_required",
                        "cloudflare_access_misconfigured",
                        "unauthorized",
                        "access_identity_not_enrolled",
                    ),
                )
            workers = anon_page.request.get(f"{self.base}/metrics/workers")
            self.assertNotEqual(workers.status, 200)
        finally:
            anon_ctx.close()

        # Authenticated non-admin (viewer).
        viewer_ctx, viewer_page, _ = self._new_context(token=self.viewer_token)
        try:
            sess = viewer_page.request.get(f"{self.base}/auth/session")
            self.assertEqual(sess.status, 200)
            body = sess.json()
            self._assert_strict_session(body, authenticated=True, role="viewer")
            self.assertNotEqual(body.get("role"), "admin")
            # Viewer is enrolled but must not be treated as administrator.
            self.assertEqual(body["role"], "viewer")
        finally:
            viewer_ctx.close()

        # Authenticated administrator.
        admin_ctx, admin_page, errors = self._new_context(token=self.admin_token)
        try:
            sess = admin_page.request.get(f"{self.base}/auth/session")
            self.assertEqual(sess.status, 200)
            body = sess.json()
            self._assert_strict_session(body, authenticated=True, role="admin")
            admin_page.goto(f"{self.base}/", wait_until="domcontentloaded")
            admin_page.wait_for_timeout(800)
            expect(admin_page.locator("html")).to_have_attribute("data-theme", "dark")
            self.assertIn("JARVIS", admin_page.content())
            self._shot(admin_page, "desktop-dashboard")
            self.assertEqual(_severe_console(errors), [], _severe_console(errors))
        finally:
            admin_ctx.close()

    def test_02_functional_navigation_settings_api(self):
        """FIX-120: page-specific visible components + settings interactions + API/JS."""
        context, page, errors = self._new_context(token=self.admin_token)
        api_statuses: dict[str, int] = {}
        try:
            page.goto(f"{self.base}/", wait_until="domcontentloaded")
            page.wait_for_timeout(600)
            main = page.locator("#main")
            expect(main).to_be_visible()

            def _navigate(route: str) -> None:
                page.evaluate(
                    """(name) => {
                      if (typeof navigate === 'function') { navigate(name); return; }
                      location.hash = name;
                    }""",
                    route,
                )
                page.wait_for_timeout(700)

            # Page-specific visible components (not just generic JARVIS chrome).
            _navigate("home")
            expect(main.locator("h1").first).to_be_visible(timeout=8000)
            self.assertGreater(len(main.locator("h1").first.inner_text().strip()), 0)
            expect(page.locator('[data-page="home"]').first).to_be_visible()
            self._shot(page, "desktop-home")

            _navigate("infrastructure")
            expect(main.get_by_role("heading", name="Infrastructure").first).to_be_visible(
                timeout=8000
            )
            self._shot(page, "desktop-infrastructure")

            _navigate("jarvis")
            expect(main.locator("h1").first).to_be_visible(timeout=8000)
            jarvis_h = main.locator("h1").first.inner_text()
            self.assertTrue(
                "jarvis" in jarvis_h.lower() or "JARVIS" in jarvis_h,
                jarvis_h,
            )
            self._shot(page, "desktop-jarvis")

            _navigate("settings")
            expect(main.get_by_role("heading", name="Settings").first).to_be_visible(timeout=8000)
            expect(page.locator("text=Save my preferences").first).to_be_visible()
            self._shot(page, "desktop-settings")

            # Settings interactions on this isolated fixture context.
            name_input = main.locator('label:has-text("Display name") input').first
            expect(name_input).to_be_visible()
            name_input.fill("Playwright Operator")
            workspace = main.locator('label:has-text("Workspace label") input').first
            workspace.fill("V2381-PW")
            density = main.locator('label:has-text("Layout density") select').first
            density.select_option("compact")
            page.locator("text=Save my preferences").first.click()
            page.wait_for_timeout(600)
            # Preferences persisted in this browser fixture.
            stored = page.evaluate(
                "() => JSON.parse(localStorage.getItem('infraops.workspace.v1') || '{}')"
            )
            self.assertEqual(stored.get("name"), "Playwright Operator")
            self.assertEqual(stored.get("workspace"), "V2381-PW")
            self.assertEqual(stored.get("density"), "compact")
            # Accent control in settings chrome when visible; density already exercised.
            accent = page.locator("#accent")
            if accent.count() and accent.is_visible():
                accent.select_option("sky")
                page.wait_for_timeout(300)
                expect(page.locator("html")).to_have_attribute("data-accent", "sky")

            # Authenticated API responses across tested pages' supporting endpoints.
            for path in ("/health", "/health/inventory", "/ready", "/auth/session", "/policy"):
                resp = page.request.get(f"{self.base}{path}")
                api_statuses[path] = resp.status
                if path == "/health":
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.json().get("version"), "2.38.1")
                elif path == "/auth/session":
                    self.assertEqual(resp.status, 200)
                    body = resp.json()
                    self.assertIs(body.get("authenticated"), True)
                    self.assertEqual(body.get("role"), "admin")
                elif path == "/policy":
                    self.assertIn(resp.status, (200, 401, 403, 503))
                else:
                    self.assertIn(resp.status, (200, 503))
            evidence = {
                "api_statuses": api_statuses,
                "console_errors": _severe_console(errors),
            }
            (SHOT_DIR / "api-js-evidence.json").write_text(
                json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
            )
            self.assertEqual(_severe_console(errors), [], _severe_console(errors))
            self._shot(page, "desktop-settings-saved")
        finally:
            context.close()

    def test_03_mobile_layout_overflow_and_usability(self):
        """FIX-120: mobile viewport — no horizontal overflow; usable nav/settings."""
        context, page, errors = self._new_context(token=self.admin_token, mobile=True)
        try:
            page.goto(f"{self.base}/", wait_until="domcontentloaded")
            page.wait_for_timeout(800)
            self.assertIn("viewport", page.content().lower())
            # Horizontal overflow must not exceed viewport.
            metrics = page.evaluate(
                """() => ({
                  clientWidth: document.documentElement.clientWidth,
                  scrollWidth: document.documentElement.scrollWidth,
                  bodyScrollWidth: document.body ? document.body.scrollWidth : 0
                })"""
            )
            self.assertLessEqual(
                metrics["scrollWidth"],
                metrics["clientWidth"] + 1,
                f"horizontal overflow: {metrics}",
            )
            self.assertLessEqual(
                metrics["bodyScrollWidth"],
                metrics["clientWidth"] + 1,
                f"body horizontal overflow: {metrics}",
            )
            # Mobile navigation remains usable via SPA navigate (menu may be CSS-gated).
            page.evaluate(
                """() => {
                  if (typeof navigate === 'function') navigate('settings');
                  else location.hash = 'settings';
                }"""
            )
            page.wait_for_timeout(700)
            expect(page.locator("#main").get_by_role("heading", name="Settings").first).to_be_visible(
                timeout=8000
            )
            expect(page.locator("text=Save my preferences").first).to_be_visible()
            save = page.locator("text=Save my preferences").first
            box = save.bounding_box()
            self.assertIsNotNone(box)
            self.assertLessEqual(box["x"] + box["width"], metrics["clientWidth"] + 1)
            self._shot(page, "mobile-settings")
            self._shot(page, "mobile-dashboard")
            self.assertEqual(_severe_console(errors), [], _severe_console(errors))
        finally:
            context.close()

    def _navigate(self, page, route: str) -> None:
        page.evaluate(
            """(name) => {
              if (typeof navigate === 'function') { navigate(name); return; }
              location.hash = name;
            }""",
            route,
        )
        page.wait_for_timeout(700)

    def test_04_premium_ux_remount_surface_and_evidence(self):
        """P10-A4: remount generated UI must open Premium UX and record evidence."""
        live_leaks = (
            "3 claim(s)",
            "Active 1",
            "1 forecast(s)",
            "1 WAN probe",
            "1 recovery check",
            "TOPOLOGY-SECRET",
        )
        evidence_path = SHOT_DIR / "premium-ux-evidence.json"
        if evidence_path.exists():
            evidence_path.unlink()

        admin_ctx, admin_page, admin_errors = self._new_context(token=self.admin_token)
        try:
            admin_page.goto(f"{self.base}/#premiumux", wait_until="domcontentloaded")
            admin_page.wait_for_selector("#main", state="visible", timeout=8000)
            self._navigate(admin_page, "premiumux")
            main = admin_page.locator("#main")
            expect(main).to_contain_text("Premium UX acceptance", timeout=8000)
            expect(main).to_contain_text("NO-GO")
            expect(main).to_contain_text("production_go=false")
            expect(main).to_contain_text("final_acceptance=false")
            honesty_body = main.inner_text()
            self.assertNotIn("Final Acceptance declared", honesty_body)
            self._shot(admin_page, "desktop-premiumux")

            status = admin_page.request.get(f"{self.base}/api/premium-ux/feature-status")
            self.assertEqual(status.status, 200)
            before = status.json()
            self.assertFalse(before.get("production_go"))
            features_before = {
                row.get("feature_id"): row for row in (before.get("feature_status") or [])
            }
            self.assertEqual(
                (features_before.get("P10-A4") or {}).get("detail"),
                "playwright_evidence_missing",
            )

            self._navigate(admin_page, "premiumuxops")
            expect(main).to_contain_text("Premium UX operations", timeout=8000)
            expect(main).to_contain_text("authZ required")
            expect(main).to_contain_text("Digital Twin")
            expect(main).to_contain_text("Network health")
            expect(main).to_contain_text("Backup status")
            ops = admin_page.request.get(f"{self.base}/api/premium-ux/operations")
            self.assertEqual(ops.status, 200)
            ops_body = ops.json()
            self.assertTrue(ops_body.get("screens"))
            self.assertFalse(ops_body.get("production_go"))
            self._shot(admin_page, "desktop-premiumuxops")
            self.assertEqual(_severe_console(admin_errors), [], _severe_console(admin_errors))
        finally:
            admin_ctx.close()

        anon_ctx, anon_page, _ = self._new_context(token=None)
        try:
            denied = anon_page.request.get(f"{self.base}/api/premium-ux/operations")
            self.assertIn(denied.status, (401, 403))
            denied_body = denied.json()
            self.assertNotIn("screens", denied_body)
            status_anon = anon_page.request.get(f"{self.base}/api/premium-ux/status")
            self.assertEqual(status_anon.status, 401)
            self.assertEqual(status_anon.json().get("error"), "cloudflare_access_required")
        finally:
            anon_ctx.close()

        # Enrolled non-admin must load the generated SPA and show the ops lock.
        viewer_ctx, viewer_page, _ = self._new_context(token=self.viewer_token)
        unauth_ui_asserted = False
        lock_text = ""
        try:
            sess = viewer_page.request.get(f"{self.base}/auth/session")
            self.assertEqual(sess.status, 200)
            self._assert_strict_session(sess.json(), authenticated=True, role="viewer")
            viewer_ops = viewer_page.request.get(f"{self.base}/api/premium-ux/operations")
            self.assertEqual(viewer_ops.status, 403)
            viewer_ops_body = viewer_ops.json()
            self.assertEqual(
                viewer_ops_body.get("error_id"), "administrator_authorization_required"
            )
            self.assertNotIn("screens", viewer_ops_body)
            viewer_page.goto(f"{self.base}/#premiumuxops", wait_until="domcontentloaded")
            viewer_page.wait_for_selector("#main", state="visible", timeout=8000)
            self._navigate(viewer_page, "premiumuxops")
            main = viewer_page.locator("#main")
            expect(main).to_contain_text("Premium UX operations", timeout=8000)
            unauth_text = main.inner_text()
            self.assertNotIn("cloudflare_access_required", unauth_text)
            for leak in live_leaks:
                self.assertNotIn(leak, unauth_text)
            if "administrator_authorization_required" in unauth_text:
                lock_text = "administrator_authorization_required"
            elif "No sensitive rows shown" in unauth_text:
                lock_text = "No sensitive rows shown"
            self.assertIn(
                lock_text,
                ("administrator_authorization_required", "No sensitive rows shown"),
                unauth_text[:500],
            )
            expect(main).to_contain_text(lock_text)
            unauth_ui_asserted = True
            self._shot(viewer_page, "desktop-premiumuxops-unauth")
        finally:
            viewer_ctx.close()

        self.assertTrue(unauth_ui_asserted)
        evidence = {
            "schema": "jarvis-premium-ux-playwright-evidence-v1",
            "runtime": "v2381-remount",
            "opened": ["premiumux", "premiumuxops", "premiumuxops_unauth"],
            "honesty": {
                "opened": True,
                "nogo": True,
                "production_go_false": True,
                "final_acceptance_false": True,
            },
            "operations_authorized": {
                "opened": True,
                "title": "Premium UX operations",
            },
            "operations_unauth": {
                "locked": True,
                "ui_asserted": True,
                "lock_text": lock_text,
                "api_status": 403,
                "error_id": "administrator_authorization_required",
                "live_cards_absent": True,
            },
            "screenshots": {
                "desktop-premiumux": "desktop-premiumux.png",
                "desktop-premiumuxops": "desktop-premiumuxops.png",
                "desktop-premiumuxops-unauth": "desktop-premiumuxops-unauth.png",
            },
            "physical_writes": False,
            "production_go": False,
        }
        evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

        admin_ctx, admin_page, _ = self._new_context(token=self.admin_token)
        try:
            after = admin_page.request.get(f"{self.base}/api/premium-ux/feature-status")
            self.assertEqual(after.status, 200)
            body = after.json()
            self.assertFalse(body.get("production_go"))
            self.assertFalse(body.get("final_acceptance"))
            features = {row.get("feature_id"): row for row in (body.get("feature_status") or [])}
            a4 = features.get("P10-A4") or {}
            self.assertEqual(a4.get("detail"), "playwright_evidence_attached")
            self.assertNotEqual(a4.get("detail"), "playwright_evidence_missing")
            self.assertTrue(a4.get("hermetic_only"))
            self.assertFalse(a4.get("operator_go"))
            for blocked in ("P10-A5", "P10-A6", "P10-A8"):
                self.assertEqual(
                    (features.get(blocked) or {}).get("slice_status"),
                    "DEPENDENCY_BLOCKED",
                    blocked,
                )
        finally:
            admin_ctx.close()


if __name__ == "__main__":
    unittest.main()
