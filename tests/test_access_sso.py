"""Cloudflare Access SSO primary IdP — SEC-02/03/06 regressions."""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from resolver import access_sso as sso
from resolver import admin_browser_auth as auth
from resolver import cloudflare_access as access
from resolver.rbac import ROLE_ADMIN, ROLE_OPERATOR, ROLE_VIEWER


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_token(
    *,
    aud: str,
    team: str,
    email: str = "admin@example.com",
    sub: str = "access-sub-admin",
    exp_delta: float = 600,
    nbf_delta: float = -30,
    kid: str = "sso-kid-1",
    key=None,
) -> tuple[dict, str, object]:
    if key is None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = {"alg": "RS256", "kid": kid}
    claims = {
        "aud": aud,
        "iss": f"https://{team}.cloudflareaccess.com",
        "exp": now + int(exp_delta),
        "nbf": now + int(nbf_delta),
        "iat": now,
        "email": email,
        "sub": sub,
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    return {kid: jwk}, f"{h}.{p}.{_b64url(sig)}", key


class AccessSsoTests(unittest.TestCase):
    def setUp(self):
        access.reset_access_jwks_cache()
        sso.reset_access_enrollment_cache()
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for key in (
            "JARVIS_CF_ACCESS_TEAM",
            "JARVIS_CF_ACCESS_AUD",
            "JARVIS_CF_ACCESS_REQUIRED",
            "JARVIS_CF_ACCESS_SSO",
            "JARVIS_CF_ACCESS_ROLE_MAP",
            "JARVIS_CF_ACCESS_ENROLLMENT_FILE",
            "JARVIS_BROWSER_PASSWORD_AUTH",
            "INFRAOPS_DEPLOYMENT",
            "INFRAOPS_ENV",
        ):
            os.environ.pop(key, None)
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        self.tmp = tempfile.TemporaryDirectory(prefix="jarvis-sso-")
        base = Path(self.tmp.name)
        self.state = base / "admin.json"
        self.sessions = base / "sessions.sqlite3"
        self.password_file = base / "password"
        self.password_file.write_text("CorrectHorseBatteryStaple!", encoding="utf-8")
        os.environ.update(
            {
                "JARVIS_ADMIN_USERNAME": "admin",
                "JARVIS_ADMIN_PASSWORD_FILE": str(self.password_file),
                "JARVIS_ADMIN_STATE_FILE": str(self.state),
                "JARVIS_ADMIN_SESSION_DB": str(self.sessions),
                "JARVIS_MFA_REQUIRED": "0",
            }
        )

    def tearDown(self):
        self._env.stop()
        self.tmp.cleanup()
        access.reset_access_jwks_cache()
        sso.reset_access_enrollment_cache()

    def _enable_access(self, team="example", aud="aud-sso-1"):
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        os.environ["JARVIS_CF_ACCESS_SSO"] = "1"
        return team, aud

    def test_sso_inactive_without_access(self):
        self.assertFalse(sso.access_sso_primary())
        self.assertTrue(sso.browser_password_auth_allowed())

    def test_enrolled_access_identity_maps_role(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin,ops@example.com:operator"
        jwks, token, _ = _make_token(aud=aud, team=team, email="ops@example.com", sub="sub-ops")
        headers = {access.ACCESS_JWT_HEADER: token}
        with mock.patch.object(access, "fetch_access_jwks", return_value=jwks):
            identity = sso.resolve_access_sso_identity(headers, jwks=jwks)
        self.assertIsNotNone(identity)
        self.assertEqual(identity.kind, "access")
        self.assertEqual(identity.role, ROLE_OPERATOR)
        self.assertEqual(identity.username, "ops@example.com")

    def test_unknown_identity_denied_never_auto_admin(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        jwks, token, _ = _make_token(aud=aud, team=team, email="stranger@example.com", sub="sub-x")
        headers = {access.ACCESS_JWT_HEADER: token}
        self.assertIsNone(sso.resolve_access_sso_identity(headers, jwks=jwks))
        payload = sso.access_sso_session_payload(headers, jwks=jwks)
        self.assertFalse(payload["authenticated"])
        self.assertEqual(payload["error"], "access_identity_not_enrolled")

    def test_unsigned_identity_headers_do_not_authorize(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "spoofed@example.com:admin"
        # No JWT — only spoofable header.
        headers = {"Cf-Access-Authenticated-User-Email": "spoofed@example.com"}
        self.assertTrue(sso.unsigned_identity_headers_present(headers))
        self.assertIsNone(sso.resolve_access_sso_identity(headers))

    def test_expired_jwt_rejected(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        jwks, token, _ = _make_token(aud=aud, team=team, exp_delta=-120)
        headers = {access.ACCESS_JWT_HEADER: token}
        self.assertIsNone(sso.verify_access_claims(headers, jwks=jwks))

    def test_nbf_future_rejected(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        jwks, token, _ = _make_token(aud=aud, team=team, nbf_delta=600)
        headers = {access.ACCESS_JWT_HEADER: token}
        self.assertIsNone(sso.verify_access_claims(headers, jwks=jwks))

    def test_jwks_key_rotation_unknown_kid_refetch(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        old_jwks, _, old_key = _make_token(aud=aud, team=team, kid="old-kid")
        new_jwks, token, _ = _make_token(aud=aud, team=team, kid="new-kid")
        headers = {access.ACCESS_JWT_HEADER: token}
        calls = {"n": 0}

        def _fetch(team_name, *, now=None, force=False):
            calls["n"] += 1
            return new_jwks if force or calls["n"] > 1 else old_jwks

        with mock.patch.object(access, "fetch_access_jwks", side_effect=_fetch):
            claims = access.verify_access_jwt(token, team=team, audience=aud)
        self.assertEqual(claims["email"], "admin@example.com")
        self.assertGreaterEqual(calls["n"], 2)

    def test_jwks_outage_fail_closed(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        _, token, _ = _make_token(aud=aud, team=team)
        headers = {access.ACCESS_JWT_HEADER: token}

        def _boom(*_a, **_k):
            raise RuntimeError("access_jwks_unavailable")

        with mock.patch.object(access, "fetch_access_jwks", side_effect=_boom):
            self.assertFalse(access.cloudflare_access_authorized(headers))
            self.assertIsNone(sso.resolve_access_sso_identity(headers))

    def test_password_login_blocked_when_sso_primary(self):
        self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        auth.initialize_from_password_file()
        with self.assertRaisesRegex(auth.AuthDenied, "sso_required"):
            auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")

    def test_resolve_request_identity_access_sso(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        jwks, token, _ = _make_token(aud=aud, team=team)
        headers = {access.ACCESS_JWT_HEADER: token}
        with mock.patch.object(access, "fetch_access_jwks", return_value=jwks):
            session = auth.bootstrap_access_sso_session(headers, jwks=jwks)
            self.assertIsNotNone(session)
            identity = auth.resolve_request_identity(
                host_valid=True,
                authorization_values=None,
                cookie_header=f"{auth.COOKIE_NAME}={session['session_id']}",
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                trusted_hosts=["jarvis.example"],
                sec_fetch_site="same-origin",
                access_headers=headers,
            )
        self.assertIsNotNone(identity)
        self.assertEqual(identity.kind, "access")
        self.assertEqual(identity.role, ROLE_ADMIN)

    def test_mutation_without_sso_session_denied(self):
        team, aud = self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        jwks, token, _ = _make_token(aud=aud, team=team)
        headers = {access.ACCESS_JWT_HEADER: token}
        with mock.patch.object(access, "fetch_access_jwks", return_value=jwks):
            identity = auth.resolve_request_identity(
                host_valid=True,
                authorization_values=None,
                cookie_header=None,
                csrf_header="csrf-token-value",
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                trusted_hosts=["jarvis.example"],
                sec_fetch_site="same-origin",
                access_headers=headers,
            )
        self.assertIsNone(identity)

    def test_enrollment_file_and_env_merge(self):
        team, aud = self._enable_access()
        path = Path(self.tmp.name) / "enroll.json"
        path.write_text(
            json.dumps(
                {
                    "identities": [
                        {"email": "file-admin@example.com", "role": "admin"},
                        {"email": "file-view@example.com", "role": "viewer"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        os.environ["JARVIS_CF_ACCESS_ENROLLMENT_FILE"] = str(path)
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "env-ops@example.com:operator"
        mapping = sso.load_access_enrollment_map(force=True)
        self.assertEqual(mapping["file-admin@example.com"], ROLE_ADMIN)
        self.assertEqual(mapping["file-view@example.com"], ROLE_VIEWER)
        self.assertEqual(mapping["env-ops@example.com"], ROLE_OPERATOR)

    def test_access_logout_url(self):
        self.assertIsNone(sso.access_logout_url())
        os.environ["JARVIS_CF_ACCESS_TEAM"] = "my-team"
        self.assertEqual(
            sso.access_logout_url(),
            "https://my-team.cloudflareaccess.com/cdn-cgi/access/logout",
        )

    def test_revoke_obsolete_password_sessions(self):
        # Password sessions while SSO off, then revoke for migration.
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        self.assertIsNotNone(auth.validate_session(session["session_id"], require_csrf=False))
        self._enable_access()
        os.environ["JARVIS_CF_ACCESS_ROLE_MAP"] = "admin@example.com:admin"
        count = auth.revoke_obsolete_password_sessions_for_sso()
        self.assertGreaterEqual(count, 1)
        self.assertIsNone(auth.validate_session(session["session_id"], require_csrf=False))

    def test_machine_bearer_unaffected_by_sso(self):
        self._enable_access()
        os.environ["INFRAOPS_INTEGRATION_ADMIN_TOKEN"] = "m" * 32
        identity = auth.resolve_request_identity(
            host_valid=True,
            authorization_values=[f"Bearer {'m'*32}"],
            cookie_header=None,
            csrf_header=None,
            method="GET",
            access_headers={},
        )
        self.assertIsNotNone(identity)
        self.assertEqual(identity.kind, "machine")

    def test_v238_embeds_access_sso(self):
        from importlib.util import module_from_spec, spec_from_file_location

        root = Path(__file__).resolve().parents[1]
        spec = spec_from_file_location("upgrade_v238_sso", root / "upgrades" / "upgrade-infraops-v238.py")
        mod = module_from_spec(spec)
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
        self.assertIn("def access_sso_primary(", patched)
        self.assertIn("access_headers=self.headers", patched)
        self.assertIn("bootstrap_access_sso_session", patched)
        self.assertIn("sso_required", patched)
        self.assertIn("Invalid credentials.", patched)
        self.assertIn("access_logout_url", patched)
        # No public forgot/reset recovery routes (comments may mention denial).
        self.assertNotIn("if self.path=='/auth/forgot'", patched)
        self.assertNotIn("if self.path=='/auth/reset'", patched)
        self.assertNotIn("password_reset_token", patched)
        self.assertIn("Intentionally no public /auth/recovery forgot-password", patched)


class AccessSsoUiContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        cls.html = (root / "ui" / "index.html").read_text(encoding="utf-8")

    def test_ui_sso_profile_and_logout(self):
        self.assertIn("jarvisSignOut", self.html)
        self.assertIn("access_logout_url", self.html)
        # Logout allowlist is a regex in JS (escaped slashes).
        self.assertIn("cdn-cgi", self.html)
        self.assertIn("cloudflareaccess", self.html)
        self.assertRegex(self.html, r"cloudflareaccess\\.com\\/cdn-cgi\\/access\\/logout")
        self.assertIn("profile-identity", self.html)
        self.assertIn("ssoRequired", self.html)
        self.assertIn("notEnrolled", self.html)
        # No public forgot-password affordance.
        self.assertNotIn("Forgot password?", self.html)
        self.assertNotIn("/auth/forgot", self.html)


if __name__ == "__main__":
    unittest.main()
