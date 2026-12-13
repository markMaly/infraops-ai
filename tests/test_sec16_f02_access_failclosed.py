"""SEC-16 F-02 regression — production fail-closed Access; no public-origin bypass.

Architectural control: production/release without JARVIS_CF_ACCESS_TEAM+AUD must
deny interactive/public routes. Webhooks stay on dedicated Host+Bearer/HMAC.
Operator CF attestation complements this software gate — it is not the sole control.
"""
from __future__ import annotations

import base64
import json
import os
import time
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from resolver import cloudflare_access as access

REPO = Path(__file__).resolve().parents[1]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_rsa_jwk_and_token(*, aud: str, team: str, exp_delta: float = 600) -> tuple[dict, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    kid = "f02-kid"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = {"alg": "RS256", "kid": kid}
    claims = {
        "aud": aud,
        "iss": f"https://{team}.cloudflareaccess.com",
        "exp": now + int(exp_delta),
        "iat": now,
        "email": "operator@example.com",
        "sub": "access-sub-1",
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    return {kid: jwk}, f"{h}.{p}.{_b64url(sig)}"


class Sec16F02FailClosedRegressionTests(unittest.TestCase):
    """Dedicated F-02 regressions — severity remains High until software+ops clear."""

    def setUp(self):
        access.reset_access_jwks_cache()
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for key in (
            "JARVIS_CF_ACCESS_TEAM",
            "JARVIS_CF_ACCESS_AUD",
            "JARVIS_CF_ACCESS_REQUIRED",
            "INFRAOPS_DEPLOYMENT",
            "INFRAOPS_ENV",
            "JARVIS_WEBHOOK_TRUSTED_HOSTS",
            "JARVIS_WEBHOOK_ALLOW_TRUSTED_HOSTS",
            "JARVIS_TRUSTED_HOSTS",
        ):
            os.environ.pop(key, None)

    def tearDown(self):
        self._env.stop()
        access.reset_access_jwks_cache()

    # --- fail-closed mandate ---

    def test_production_without_access_env_denies_interactive_and_public(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        self.assertTrue(access.production_or_release_mode())
        self.assertTrue(access.access_required())
        self.assertTrue(access.access_misconfigured())
        self.assertEqual(access.origin_access_deny_reason(), "cloudflare_access_misconfigured")
        for path in ("/", "/ready", "/auth/session", "/budget", "/auth/login"):
            self.assertFalse(
                access.origin_access_gate(path=path, headers_get={}, host_valid=True),
                msg=f"bypass:{path}",
            )
            self.assertFalse(
                access.cloudflare_access_authorized({}),
                msg=f"authz_bypass:{path}",
            )

    def test_prod_and_release_labels_fail_closed(self):
        for label in ("production", "prod", "release"):
            with self.subTest(label=label):
                os.environ["INFRAOPS_DEPLOYMENT"] = label
                os.environ.pop("JARVIS_CF_ACCESS_TEAM", None)
                os.environ.pop("JARVIS_CF_ACCESS_AUD", None)
                self.assertTrue(access.access_misconfigured())
                self.assertFalse(
                    access.origin_access_gate(path="/ready", headers_get={}, host_valid=True)
                )

    def test_infraops_env_production_also_fail_closed(self):
        os.environ["INFRAOPS_ENV"] = "production"
        os.environ.pop("INFRAOPS_DEPLOYMENT", None)
        self.assertTrue(access.production_or_release_mode())
        self.assertFalse(
            access.origin_access_gate(path="/", headers_get={}, host_valid=False)
        )

    def test_cannot_disable_failclosed_under_production(self):
        """JARVIS_CF_ACCESS_REQUIRED=0 must not open the gate in production."""
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        os.environ["JARVIS_CF_ACCESS_REQUIRED"] = "0"
        self.assertTrue(access.access_required())
        self.assertTrue(access.access_misconfigured())
        self.assertFalse(
            access.origin_access_gate(path="/ready", headers_get={}, host_valid=True)
        )

    def test_forwarded_headers_never_grant_access_when_misconfigured(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        headers = {
            "X-Forwarded-For": "127.0.0.1",
            "CF-Connecting-IP": "127.0.0.1",
            "X-Real-IP": "127.0.0.1",
            "X-Forwarded-Host": "localhost",
            "Host": "127.0.0.1:8090",
        }
        self.assertFalse(
            access.origin_access_gate(
                path="/ready",
                headers_get=headers,
                host_valid=True,
                client_address=("203.0.113.50", 443),
            )
        )

    # --- configured production path ---

    def test_production_with_access_requires_valid_jwt(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        team, aud = "example", "aud-uuid-f02"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        self.assertFalse(access.access_misconfigured())
        self.assertEqual(access.origin_access_deny_reason(), "cloudflare_access_required")
        self.assertFalse(
            access.origin_access_gate(path="/ready", headers_get={}, host_valid=True)
        )
        jwks, token = _make_rsa_jwk_and_token(aud=aud, team=team)
        self.assertTrue(
            access.origin_access_gate(
                path="/ready",
                headers_get={access.ACCESS_JWT_HEADER: token},
                host_valid=False,
                jwks=jwks,
            )
        )

    # --- M2M webhook path remains separate (not weakened) ---

    def test_webhook_bypasses_access_even_in_production_misconfigured(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        # No TEAM/AUD — interactive fails closed; webhooks still bypass JWT.
        self.assertTrue(
            access.origin_access_gate(
                path="/grafana-webhook", headers_get={}, host_valid=False
            )
        )
        self.assertTrue(
            access.origin_access_gate(
                path="/grafana-alertmanager-webhook", headers_get={}, host_valid=False
            )
        )
        # Host gate still required for webhook delivery (separate control).
        self.assertFalse(
            access.webhook_host_authorized("evil.example", host_valid=False)
        )
        self.assertTrue(
            access.webhook_host_authorized("localhost:8090", host_valid=True)
        )
        os.environ["JARVIS_WEBHOOK_TRUSTED_HOSTS"] = "jarvis-hooks.example"
        self.assertTrue(
            access.webhook_host_authorized("jarvis-hooks.example", host_valid=False)
        )

    def test_non_webhook_paths_do_not_inherit_webhook_bypass(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        for path in (
            "/grafana-webhook/../ready",
            "/grafana-webhook%2e%2e/ready",
            "/Grafana-Webhook",
            "/api/grafana-webhook",
        ):
            self.assertFalse(
                access.path_bypasses_access_jwt(path),
                msg=f"path_smuggle:{path}",
            )
            # Gate uses split('?',1)[0] only — smuggled paths must not open.
            base = path.split("?", 1)[0]
            if base not in ("/grafana-webhook", "/grafana-alertmanager-webhook"):
                self.assertFalse(
                    access.origin_access_gate(path=path, headers_get={}, host_valid=True),
                    msg=f"gate_smuggle:{path}",
                )

    # --- loopback health (tunnel-friendly) preserved ---

    def test_loopback_health_bypass_preserved_under_production(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = "example"
        os.environ["JARVIS_CF_ACCESS_AUD"] = "aud-1"
        self.assertTrue(
            access.origin_access_gate(
                path="/health",
                headers_get={},
                host_valid=True,
                client_address=("127.0.0.1", 9),
            )
        )
        # Non-loopback peer cannot use health bypass.
        self.assertFalse(
            access.origin_access_gate(
                path="/health",
                headers_get={},
                host_valid=True,
                client_address=("198.51.100.2", 9),
            )
        )

    # --- non-production convenience (CI / lab) ---

    def test_non_production_without_access_remains_open(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        self.assertFalse(access.access_required())
        self.assertFalse(access.access_misconfigured())
        self.assertTrue(
            access.origin_access_gate(path="/", headers_get={}, host_valid=False)
        )

    def test_explicit_required_flag_in_lab_fail_closed(self):
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        os.environ["JARVIS_CF_ACCESS_REQUIRED"] = "1"
        self.assertTrue(access.access_misconfigured())
        self.assertFalse(
            access.origin_access_gate(path="/ready", headers_get={}, host_valid=True)
        )

    # --- upgrade embed contract ---

    def test_v238_emits_deny_reason_and_failclosed_wiring(self):
        src = (REPO / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        self.assertIn("origin_access_deny_reason", src)
        self.assertIn("origin_access_gate(path=self.path", src)
        self.assertIn("Production/release without JARVIS_CF_ACCESS_", src)
        # Webhook Host gate preserved in AUTH_ROUTE_POST (M2M not weakened).
        self.assertIn("webhook_host_authorized", src)
        mod = (REPO / "resolver" / "cloudflare_access.py").read_text(encoding="utf-8")
        self.assertIn("cloudflare_access_misconfigured", mod)
        self.assertIn("access_misconfigured", mod)
        self.assertIn("production_or_release_mode", mod)
        env_ex = (REPO / "deploy" / "agent.env.example").read_text(encoding="utf-8")
        self.assertIn("JARVIS_HTTP_BIND=127.0.0.1", env_ex)
        self.assertIn("INFRAOPS_DEPLOYMENT=production", env_ex)


if __name__ == "__main__":
    unittest.main()
