"""SEC-16 F-02 — in-app Cloudflare Access JWT + webhook Host gate."""
from __future__ import annotations

import base64
import json
import os
import time
import unittest
from unittest import mock

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from resolver import cloudflare_access as access


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_rsa_jwk_and_token(*, aud: str, team: str, exp_delta: float = 600) -> tuple[dict, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    kid = "test-kid-1"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = {"alg": "RS256", "kid": kid}
    claims = {
        "aud": aud,
        "iss": f"https://{team}.cloudflareaccess.com",
        "exp": now + int(exp_delta),
        "iat": now,
        "email": "operator@example.com",
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    token = f"{h}.{p}.{_b64url(sig)}"
    return {kid: jwk}, token


class CloudflareAccessOriginTests(unittest.TestCase):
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
        # Hermetic non-production baseline (CI may export INFRAOPS_DEPLOYMENT=test).
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"

    def tearDown(self):
        self._env.stop()
        access.reset_access_jwks_cache()

    def test_access_not_enforced_without_env(self):
        self.assertFalse(access.access_enforced())
        self.assertTrue(access.origin_access_gate(path="/", headers_get={}, host_valid=False))

    def test_enforced_rejects_missing_jwt_on_public_and_ready(self):
        os.environ["JARVIS_CF_ACCESS_TEAM"] = "example"
        os.environ["JARVIS_CF_ACCESS_AUD"] = "aud-uuid-1"
        self.assertTrue(access.access_enforced())
        for path in ("/", "/ready", "/auth/session", "/budget"):
            self.assertFalse(
                access.origin_access_gate(path=path, headers_get={}, host_valid=True),
                msg=path,
            )

    def test_webhook_bypasses_access_jwt(self):
        os.environ["JARVIS_CF_ACCESS_TEAM"] = "example"
        os.environ["JARVIS_CF_ACCESS_AUD"] = "aud-uuid-1"
        self.assertTrue(
            access.origin_access_gate(
                path="/grafana-webhook", headers_get={}, host_valid=False
            )
        )

    def test_loopback_health_bypass(self):
        os.environ["JARVIS_CF_ACCESS_TEAM"] = "example"
        os.environ["JARVIS_CF_ACCESS_AUD"] = "aud-uuid-1"
        self.assertTrue(
            access.origin_access_gate(
                path="/health",
                headers_get={},
                host_valid=True,
                client_address=("127.0.0.1", 12345),
            )
        )
        self.assertFalse(
            access.origin_access_gate(
                path="/health",
                headers_get={},
                host_valid=True,
                client_address=("203.0.113.9", 12345),
            )
        )

    def test_valid_jwt_accepts(self):
        team, aud = "example", "aud-uuid-1"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        jwks, token = _make_rsa_jwk_and_token(aud=aud, team=team)
        headers = {access.ACCESS_JWT_HEADER: token}
        self.assertTrue(
            access.origin_access_gate(
                path="/ready", headers_get=headers, host_valid=False, jwks=jwks
            )
        )

    def test_bad_aud_rejects(self):
        team = "example"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = "expected-aud"
        jwks, token = _make_rsa_jwk_and_token(aud="other-aud", team=team)
        headers = {access.ACCESS_JWT_HEADER: token}
        self.assertFalse(
            access.cloudflare_access_authorized(headers, jwks=jwks)
        )

    def test_webhook_host_gate(self):
        self.assertTrue(access.webhook_host_authorized("localhost:8090", host_valid=True))
        self.assertFalse(
            access.webhook_host_authorized("evil.example", host_valid=False)
        )
        os.environ["JARVIS_WEBHOOK_TRUSTED_HOSTS"] = "jarvis-hooks.example"
        self.assertTrue(
            access.webhook_host_authorized("jarvis-hooks.example", host_valid=False)
        )

    def test_proxy_ip_headers_documented(self):
        names = access.proxy_ip_headers_must_be_ignored()
        self.assertIn("X-Forwarded-For", names)
        self.assertIn("CF-Connecting-IP", names)

    def test_access_identity_for_rate_limit(self):
        self.assertEqual(
            access.access_identity_for_rate_limit({}, fallback="127.0.0.1"),
            "127.0.0.1",
        )
        team, aud = "example", "aud-uuid-1"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        jwks, token = _make_rsa_jwk_and_token(aud=aud, team=team)
        headers = {access.ACCESS_JWT_HEADER: token}
        ident = access.access_identity_for_rate_limit(
            headers, fallback="127.0.0.1", jwks=jwks
        )
        # Prefer immutable sub when present; fixture has email only → email fallback.
        self.assertTrue(ident.startswith("cfaccess:"))
        self.assertIn("operator@example.com", ident)

    def test_jwt_too_large_rejected(self):
        team, aud = "example", "aud-uuid-1"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        jwks, token = _make_rsa_jwk_and_token(aud=aud, team=team)
        huge = token + ("x" * (access.MAX_ACCESS_JWT_CHARS + 10))
        # Malformed after padding — size check fires first on authorize path.
        self.assertFalse(
            access.cloudflare_access_authorized(
                {access.ACCESS_JWT_HEADER: "a." + ("b" * access.MAX_ACCESS_JWT_CHARS) + ".c"},
                jwks=jwks,
            )
        )
        with self.assertRaises(ValueError):
            access.verify_access_jwt(huge[: access.MAX_ACCESS_JWT_CHARS + 1], team=team, audience=aud, jwks=jwks)

    def test_unknown_kid_negative_cache_bounds_fetches(self):
        team, aud = "example", "aud-uuid-1"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        jwks, token = _make_rsa_jwk_and_token(aud=aud, team=team)
        # Seed cache with known keys (no matching kid for forged header).
        # last_fetch_at in the past so the first unknown-kid force refresh is allowed.
        access._JWKS_CACHE["team"] = team
        access._JWKS_CACHE["keys"] = jwks
        access._JWKS_CACHE["fetched_at"] = time.time()
        access._JWKS_CACHE["last_fetch_at"] = time.time() - 120
        # Build token with unknown kid but valid structure from a different key material.
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.backends import default_backend
        import base64
        import json as _json

        def _b64url(data: bytes) -> str:
            return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

        key = rsa.generate_private_key(65537, 2048, default_backend())
        header = {"alg": "RS256", "kid": "missing-kid-xyz"}
        claims = {
            "aud": aud,
            "iss": f"https://{team}.cloudflareaccess.com",
            "exp": int(time.time()) + 600,
            "iat": int(time.time()),
            "email": "x@example.com",
            "sub": "x",
        }
        h = _b64url(_json.dumps(header, separators=(",", ":")).encode())
        p = _b64url(_json.dumps(claims, separators=(",", ":")).encode())
        sig = key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
        bad = f"{h}.{p}.{_b64url(sig)}"

        calls = {"n": 0}
        real_fetch = access._fetch_jwks_network

        def _count_fetch(team_name):
            calls["n"] += 1
            return dict(jwks)

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_count_fetch):
            # First unknown kid → one force refresh, then negative cache.
            with self.assertRaises(ValueError):
                access.verify_access_jwt(bad, team=team, audience=aud)
            first = calls["n"]
            self.assertGreaterEqual(first, 1)
            # Subsequent unknowns for same kid must not hit network again while negatively cached.
            for _ in range(5):
                with self.assertRaises(ValueError):
                    access.verify_access_jwt(bad, team=team, audience=aud)
            self.assertEqual(calls["n"], first)


if __name__ == "__main__":
    unittest.main()
