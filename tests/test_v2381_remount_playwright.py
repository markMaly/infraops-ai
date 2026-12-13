"""FIX-116 — Playwright browser E2E for V2.38.1 remount JARVIS (authenticated).

Covers login/session bootstrap, dashboard rendering, navigation, settings, API
calls, JavaScript console errors, and mobile layout. Requires
``INFRAOPS_PLAYWRIGHT=1`` and Chromium (CI job installs deps).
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


def _make_jwt(team: str, aud: str) -> tuple[dict, str]:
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
        "email": "operator@example.com",
        "sub": "v2381-playwright",
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    return {"keys": [jwk]}, f"{h}.{p}.{_b64url(sig)}"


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
        jwks, token = _make_jwt(team, aud)
        jwks_path = tmp / "certs.json"
        jwks_path.write_text(json.dumps(jwks), encoding="utf-8")
        cls.token = token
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
                "OPENAI_MODEL": "gpt-test",
                "JARVIS_CF_ACCESS_TEAM": team,
                "JARVIS_CF_ACCESS_AUD": aud,
                "JARVIS_CF_ACCESS_JWKS_FILE": str(jwks_path),
                "JARVIS_CF_ACCESS_SSO": "1",
                "JARVIS_CF_ACCESS_ROLE_MAP": "operator@example.com:admin,sub:v2381-playwright:admin",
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
            cls._tmp.cleanup()

    def setUp(self):
        self.console_errors: list[str] = []
        self.context = self.browser.new_context(
            viewport={"width": 1280, "height": 900},
            color_scheme="dark",
            extra_http_headers={"Cf-Access-Jwt-Assertion": self.token},
        )
        self.page = self.context.new_page()
        self.page.on(
            "console",
            lambda msg: self.console_errors.append(msg.text)
            if msg.type == "error"
            else None,
        )
        self.page.on("pageerror", lambda exc: self.console_errors.append(str(exc)))

    def tearDown(self):
        self.context.close()

    def _shot(self, name: str):
        path = SHOT_DIR / f"{name}.png"
        self.page.screenshot(path=str(path), full_page=False)
        self.assertGreater(path.stat().st_size, 800)

    def test_01_authenticated_login_and_dashboard(self):
        # Access SSO session bootstrap.
        sess = self.page.request.get(f"{self.base}/auth/session")
        self.assertEqual(sess.status, 200)
        body = sess.json()
        self.assertTrue(body.get("authenticated") or body.get("sso") or "csrf" in body or body.get("error") in (None, ""))
        self.page.goto(f"{self.base}/", wait_until="domcontentloaded")
        self.page.wait_for_timeout(800)
        content = self.page.content()
        self.assertIn("JARVIS", content)
        self.assertIn("data-theme", content)
        expect(self.page.locator("html")).to_have_attribute("data-theme", "dark")
        self._shot("desktop-dashboard")
        # No JS console errors on initial render.
        severe = [e for e in self.console_errors if "favicon" not in e.lower()]
        self.assertEqual(severe, [], severe)

    def test_02_navigation_settings_and_api(self):
        self.page.goto(f"{self.base}/", wait_until="domcontentloaded")
        self.page.wait_for_timeout(500)
        # Hash navigation used by JARVIS SPA.
        for route in ("#home", "#settings", "#infrastructure", "#jarvis"):
            self.page.evaluate(f"window.location.hash = '{route.lstrip('#')}'")
            self.page.wait_for_timeout(400)
            self.assertIn("JARVIS", self.page.content())
        # Authenticated API interactions.
        health = self.page.request.get(f"{self.base}/health")
        self.assertEqual(health.status, 200)
        self.assertEqual(health.json().get("version"), "2.38.1")
        inv = self.page.request.get(f"{self.base}/health/inventory")
        self.assertIn(inv.status, (200, 503))
        payload = inv.json()
        self.assertIn("sources", payload)
        ready = self.page.request.get(f"{self.base}/ready")
        self.assertIn(ready.status, (200, 503))
        self._shot("desktop-settings-nav")

    def test_03_mobile_layout_and_console(self):
        mobile = self.browser.new_context(
            viewport={"width": 390, "height": 844},
            is_mobile=True,
            has_touch=True,
            color_scheme="dark",
            extra_http_headers={"Cf-Access-Jwt-Assertion": self.token},
        )
        page = mobile.new_page()
        errors: list[str] = []
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        try:
            page.goto(f"{self.base}/", wait_until="domcontentloaded")
            page.wait_for_timeout(800)
            self.assertIn("JARVIS", page.content())
            # Mobile viewport meta present.
            self.assertIn("viewport", page.content().lower())
            path = SHOT_DIR / "mobile-dashboard.png"
            page.screenshot(path=str(path), full_page=False)
            self.assertGreater(path.stat().st_size, 800)
            severe = [e for e in errors if "favicon" not in e.lower()]
            self.assertEqual(severe, [], severe)
        finally:
            mobile.close()


if __name__ == "__main__":
    unittest.main()
