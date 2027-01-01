"""Signed-in desktop and mobile workspace SSE against the generated runtime."""
from __future__ import annotations

import base64
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("INFRAOPS_PLAYWRIGHT") == "1"

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@unittest.skipUnless(ENABLED and sync_playwright is not None, "set INFRAOPS_PLAYWRIGHT=1 and install Playwright")
class OperationsWorkspaceSignedInSseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        runtime = Path(os.environ.get("INFRAOPS_V2381_RUNTIME_DIR") or (ROOT / "build" / "v2381-runtime-workspace"))
        subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts" / "v2381_materialize_runtime.py"), "--out", str(runtime)],
            check=True,
            cwd=str(ROOT),
        )
        cls.runtime = runtime
        cls._tmp = tempfile.TemporaryDirectory(prefix="ows-sse-")
        tmp = Path(cls._tmp.name)
        cls.db = tmp / "history.db"
        fixture = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"
        with sqlite3.connect(str(cls.db)) as conn:
            conn.executescript(fixture.read_text(encoding="utf-8"))
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        pub = key.public_key().public_numbers()

        def _int_b64(n: int) -> str:
            length = (n.bit_length() + 7) // 8
            return _b64url(n.to_bytes(length, "big"))

        kid = "ows-sse-kid"
        team, aud = "ows-sse", "aud-ows-sse"
        jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
        now = int(time.time())
        header = {"alg": "RS256", "kid": kid}
        claims = {
            "aud": aud,
            "iss": f"https://{team}.cloudflareaccess.com",
            "exp": now + 1800,
            "iat": now,
            "email": "operator@example.com",
            "sub": "ows-sse-admin",
        }
        h = _b64url(json.dumps(header, separators=(",", ":")).encode())
        p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
        sig = key.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        cls.token = f"{h}.{p}.{_b64url(sig)}"
        jwks_path = tmp / "certs.json"
        jwks_path.write_text(json.dumps({"keys": [jwk]}), encoding="utf-8")
        cls.session_db = tmp / "jarvis-admin-sessions.sqlite3"
        cls.port = _free_port()
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": str(ROOT),
                "JARVIS_HTTP_BIND": "127.0.0.1",
                "INFRAOPS_AGENT_HTTP_PORT": str(cls.port),
                "INFRAOPS_AGENT_DATABASE": str(cls.db),
                "INFRAOPS_AGENT_STOP_DATABASE": str(cls.db),
                "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
                "INFRAOPS_OPERATING_MODE": "shadow",
                "INFRAOPS_DEPLOYMENT": "production",
                "INFRAOPS_AGENT_DATABASE_UID": str(os.getuid()),
                "INFRAOPS_V2381_RUNTIME_DIR": str(runtime),
                "OPENAI_MODEL": "gpt-test",
                "JARVIS_ADMIN_SESSION_DB": str(cls.session_db),
                "JARVIS_ADMIN_STATE_FILE": str(tmp / "jarvis-admin-auth.json"),
                "JARVIS_CF_ACCESS_TEAM": team,
                "JARVIS_CF_ACCESS_AUD": aud,
                "JARVIS_CF_ACCESS_JWKS_FILE": str(jwks_path),
                "JARVIS_CF_ACCESS_SSO": "1",
                "JARVIS_CF_ACCESS_ROLE_MAP": "operator@example.com:admin,sub:ows-sse-admin:admin",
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
        deadline = time.time() + 90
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
        cls._pw = sync_playwright().start()
        cls.browser = cls._pw.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])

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

    def _context(self, mobile=False):
        kwargs = {"extra_http_headers": {"Cf-Access-Jwt-Assertion": self.token}, "color_scheme": "dark"}
        if mobile:
            kwargs.update({"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True})
        else:
            kwargs["viewport"] = {"width": 1280, "height": 900}
        context = self.browser.new_context(**kwargs)
        page = context.new_page()
        return context, page

    def _exercise(self, mobile=False):
        context, page = self._context(mobile=mobile)
        try:
            page.goto(self.base + "/", wait_until="domcontentloaded")
            page.goto(self.base + "/#home", wait_until="domcontentloaded")
            session = page.request.get(self.base + "/auth/session")
            self.assertEqual(session.status, 200)
            self.assertTrue(session.json().get("authenticated"))
            page.get_by_text("Operations workspace").wait_for(timeout=20000)
            page.locator("body").evaluate("node => { node.dataset.owsAlive = '1'; }")
            session_cookie = next(item["value"] for item in context.cookies() if item["name"] == "jarvis_admin_session")
            auth_headers = {"Cf-Access-Jwt-Assertion": self.token, "Cookie": "jarvis_admin_session=" + session_cookie}
            before = page.request.get(self.base + "/operations-workspace?environment=default", headers=auth_headers)
            self.assertEqual(before.status, 200)
            marker = "sse-live-%s" % ("mobile" if mobile else "desktop")
            with sqlite3.connect(str(self.db)) as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)"
                )
                conn.execute(
                    "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                    (marker, json.dumps({"labels": {"alertname": marker, "service": "dns", "environment": "default"}}), "firing", time.time(), time.time(), "s", None, None),
                )
                sequence = int(conn.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM workspace_events").fetchone()[0])
                conn.execute(
                    "INSERT INTO workspace_events(event_id,idempotency_key,type,source,subject,correlation_id,causation_id,sequence,observed_at,payload,processed) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,0)",
                    (marker, marker, "incident.history_indexed", "operations.workspace", marker, marker, None, sequence, time.time(), json.dumps({"environment": "default", "alert": marker})),
                )
                conn.commit()
                stored = conn.execute("SELECT COUNT(*) FROM incidents WHERE id=?", (marker,)).fetchone()[0]
            self.assertEqual(stored, 1)
            page.get_by_text(marker).first.wait_for(timeout=20000)
            self.assertEqual(page.locator("body").get_attribute("data-ows-alive"), "1")
            events = page.request.get(self.base + "/operations-workspace/events?hold_seconds=1&environment=default", headers=auth_headers)
            self.assertEqual(events.status, 200)
            self.assertIn("text/event-stream", events.headers.get("content-type", ""))
            with sqlite3.connect(str(self.session_db)) as conn:
                revoked = conn.execute("UPDATE sessions SET revoked=1 WHERE revoked=0").rowcount
                conn.commit()
            self.assertGreaterEqual(revoked, 1)
            replay = page.request.get(self.base + "/operations-workspace/timeline?environment=default", headers=auth_headers)
            self.assertIn(replay.status, (401, 403))
            events_after = page.request.get(self.base + "/operations-workspace/events?hold_seconds=0&environment=default", headers=auth_headers)
            self.assertIn(events_after.status, (401, 403))
            shot = Path("/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/media") / ("pr61-sse-%s.png" % ("mobile" if mobile else "desktop"))
            shot.parent.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(shot), full_page=False)
        finally:
            context.close()

    def test_signed_in_sse_desktop(self):
        self._exercise(mobile=False)

    def test_signed_in_sse_mobile(self):
        self._exercise(mobile=True)


if __name__ == "__main__":
    unittest.main()
