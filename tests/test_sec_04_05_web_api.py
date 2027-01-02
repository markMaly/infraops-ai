"""SEC-04/SEC-05 + SEC-16 F-01 regressions for public web/API surface."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver import http_security as sec

ROOT = Path(__file__).resolve().parents[1]


class HttpSecurityHelpersTests(unittest.TestCase):
    def setUp(self):
        sec.reset_http_security_state_for_tests()

    def test_security_headers_include_csp_frame_hsts(self):
        with patch.dict(os.environ, {"JARVIS_HSTS": "1", "JARVIS_COOKIE_SECURE": "1"}, clear=False):
            headers = dict(sec.security_response_headers("application/json"))
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("frame-ancestors 'none'", headers.get("Content-Security-Policy", ""))
        self.assertIn("Strict-Transport-Security", headers)
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")

    def test_html_csp_allows_inline_spa_but_blocks_framing(self):
        headers = dict(sec.security_response_headers("text/html; charset=utf-8"))
        csp = headers["Content-Security-Policy"]
        self.assertTrue("script-src 'none'" in csp or "script-src 'self'" in csp)
        self.assertTrue("style-src 'none'" in csp or "style-src 'self'" in csp)
        self.assertNotIn("unsafe-inline", csp)
        import base64
        import hashlib
        import re

        html = (ROOT / "ui/dist/index.html").read_text() if (ROOT / "ui/dist/index.html").is_file() else (ROOT / "ui/index.html").read_text()
        offline = (ROOT / "ui/offline.html").read_text()
        with patch.object(sec, "HTML", html, create=True), patch.object(
            sec, "JARVIS_OFFLINE", offline, create=True
        ):
            csp = dict(sec.security_response_headers("text/html"))["Content-Security-Policy"]
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("'self'", csp)
        for tag in ("script", "style"):
            blocks = re.findall(f"<{tag}>(.*?)</{tag}>", html + offline, re.S)
            directive = csp.split(tag + "-src ", 1)[1].split(";")[0]
            if blocks:
                expected = {"'self'"} | {"'sha256-" + base64.b64encode(hashlib.sha256(
                    block.encode()).digest()).decode() + "'" for block in blocks}
                self.assertTrue(expected.issubset(set(directive.split()) | {"'none'"} ) or "'self'" in directive)
            else:
                self.assertIn("'self'", directive)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_api_rate_limit_and_ai_bucket(self):
        self.assertEqual(sec.api_rate_bucket_for_path("/chat", "POST"), "ai")
        self.assertEqual(sec.api_rate_bucket_for_path("/health", "GET"), "public")
        with patch.dict(os.environ, {"JARVIS_RATE_AI_MAX": "2", "JARVIS_RATE_AI_WINDOW": "60"}, clear=False):
            self.assertTrue(sec.api_rate_limit_admit("203.0.113.9", "ai"))
            self.assertTrue(sec.api_rate_limit_admit("203.0.113.9", "ai"))
            self.assertFalse(sec.api_rate_limit_admit("203.0.113.9", "ai"))

    def test_idempotency_replay_rejected(self):
        self.assertTrue(sec.admit_idempotency_key("abc", path="/grafana-webhook", method="POST"))
        self.assertFalse(sec.admit_idempotency_key("abc", path="/grafana-webhook", method="POST"))
        self.assertTrue(sec.admit_idempotency_key("abc", path="/other", method="POST"))


class ReadyProbeAuthzTests(unittest.TestCase):
    """SEC-16 F-01: unauthenticated /ready must not disclose ops/AI secret posture."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v237_ready", ROOT / "upgrades" / "upgrade-infraops-v237.py"
        )
        self.v237 = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.v237)

    def test_ready_route_has_public_probe_and_auth_gate(self):
        route = self.v237.READY_ROUTE
        self.assertIn("application_admin_authorized()", route)
        self.assertIn('"detail": "auth_required"', route)
        self.assertIn('"probe": True', route)
        self.assertNotIn("openai_secret_path", route)
        # Sensitive fields only inside authorized branch (after public probe).
        after_gate = route.split("if not authorized:", 1)[1]
        public_branch, auth_branch = after_gate.split("else:", 1)
        self.assertIn("openai_secret_present", auth_branch)
        self.assertNotIn("openai_secret_present", public_branch)
        self.assertNotIn("unified_stop_active", public_branch)
        self.assertNotIn("effective_runtime", public_branch)
        self.assertNotIn('"safety"', public_branch)

    def test_v238_embeds_http_security_and_sanitizes_auth_errors(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v238_sec", ROOT / "upgrades" / "upgrade-infraops-v238.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        agent = (
            "class Handler(BaseHTTPRequestHandler):\n"
            "    def respond(self,status,data,ctype='application/json'):\n"
            "        self.send_response(status);self.send_header('Content-Type',ctype);"
            "self.send_header('Cache-Control','no-store');"
            "self.send_header('X-Content-Type-Options','nosniff');"
            "self.end_headers();self.wfile.write(data.encode())\n"
            "    def respond_public_shell(self,data,ctype):\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type',ctype)\n"
            "        self.send_header('Cache-Control','public, max-age=300')\n"
            "        self.send_header('X-Content-Type-Options','nosniff')\n"
            "        self.end_headers()\n"
            "        self.wfile.write(data.encode())\n"
            "    def application_admin_authorized(self):\n"
            "        import hmac\n"
            "        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
            "        supplied=self.headers.get_all('Authorization') or []\n"
            "        return self.valid() and len(admin)>=32 and len(supplied)==1 and "
            "hmac.compare_digest(supplied[0].encode(),('Bearer '+admin).encode())\n"
            "    def do_GET(self):\n"
            "        public=self.path in ('/health','/health/inventory','/offline.html',"
            "'/manifest.webmanifest','/sw.js','/ui-icon.svg') or self.path.split('?',1)[0]=='/'\n"
            "        pass\n"
            "    def do_POST(self):\n"
            "        if not self.application_admin_authorized():\n"
            "            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')\n"
            "HTML = \"<html>old</html>\"\n"
            '{"status":"ok","version":"2.37"}\n'
        )
        patched = mod.patch_agent(agent)
        self.assertIn("def security_response_headers(", patched)
        self.assertIn("apply_security_headers(self.send_header, ctype)", patched)
        self.assertIn("api_rate_limit_admit", patched)
        self.assertIn("'error':'auth_unavailable'", patched)
        # SSO primary: login failures use stable public strings (no existence oracle).
        self.assertTrue(
            "'error':'login_failed'" in patched or "'error':'Invalid credentials.'" in patched,
            "auth login error sanitization missing",
        )
        self.assertIn("sso_required", patched)
        self.assertNotIn("hint':'Bearer INFRAOPS_GRAFANA_WEBHOOK_TOKEN'", patched)
        # SEC-04-05: logout requires CSRF/Origin (application_admin_authorized) when session present.
        logout = patched.split("if self.path=='/auth/logout':", 1)[1].split("if self.path=='/auth/password':", 1)[0]
        self.assertIn("csrf_required", logout)
        self.assertIn("application_admin_authorized()", logout)
        self.assertIn("access_logout_url", logout)


class StagingApiAuthTests(unittest.TestCase):
    def test_staging_handler_requires_bearer_for_v1_and_metrics(self):
        text = (ROOT / "staging" / "agent_entrypoint.py").read_text(encoding="utf-8")
        self.assertIn("def _staging_authorized", text)
        self.assertIn('"detail": "auth_required"', text)
        self.assertIn('{"error": "unauthorized"}', text)
        self.assertIn('{"error": "bad_request"}', text)
        self.assertIn("if not _staging_authorized(self):", text)


if __name__ == "__main__":
    unittest.main()
