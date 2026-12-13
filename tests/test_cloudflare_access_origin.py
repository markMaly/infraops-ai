"""SEC-16 F-02 — in-app Cloudflare Access JWT + webhook Host gate."""
from __future__ import annotations

import base64
import json
import os
import threading
import time
import unittest
from typing import Any
from unittest import mock

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from resolver import cloudflare_access as access


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_rsa_jwk_and_token(
    *,
    aud: str,
    team: str,
    exp_delta: float = 600,
    kid: str = "test-kid-1",
    email: str = "operator@example.com",
    private_key=None,
) -> tuple[dict, str, Any]:
    key = private_key or rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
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
        "iat": now,
        "email": email,
        "sub": f"sub-{kid}",
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    token = f"{h}.{p}.{_b64url(sig)}"
    return {kid: jwk}, token, key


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
        jwks, token, _ = _make_rsa_jwk_and_token(aud=aud, team=team)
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
        jwks, token, _ = _make_rsa_jwk_and_token(aud="other-aud", team=team)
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
        jwks, token, _ = _make_rsa_jwk_and_token(aud=aud, team=team)
        headers = {access.ACCESS_JWT_HEADER: token}
        ident = access.access_identity_for_rate_limit(
            headers, fallback="127.0.0.1", jwks=jwks
        )
        # Prefer immutable sub when present.
        self.assertTrue(ident.startswith("cfaccess:"))
        self.assertTrue(
            ident.startswith("cfaccess:sub:") or "operator@example.com" in ident
        )

    def test_jwt_too_large_rejected(self):
        team, aud = "example", "aud-uuid-1"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        jwks, token, _ = _make_rsa_jwk_and_token(aud=aud, team=team)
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
        jwks, token, _ = _make_rsa_jwk_and_token(aud=aud, team=team)
        # Seed cache with known keys (no matching kid for forged header).
        # last_fetch_at in the past so the first unknown-kid force refresh is allowed.
        access._JWKS_CACHE["team"] = team
        access._JWKS_CACHE["keys"] = jwks
        access._JWKS_CACHE["fetched_at"] = time.time()
        access._JWKS_CACHE["last_fetch_at"] = time.time() - 120
        # Build token with unknown kid but valid structure from a different key material.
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
        h = _b64url(json.dumps(header, separators=(",", ":")).encode())
        p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
        sig = key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
        bad = f"{h}.{p}.{_b64url(sig)}"

        calls = {"n": 0}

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

    # --- AUD-R5-02: max stale age / rotation / revoked / outage ---

    def _seed_jwks_cache(self, team: str, jwks: dict, *, fetched_at: float, last_fetch_at: float | None = None):
        access._JWKS_CACHE["team"] = team
        access._JWKS_CACHE["keys"] = dict(jwks)
        access._JWKS_CACHE["fetched_at"] = float(fetched_at)
        access._JWKS_CACHE["last_fetch_at"] = float(
            last_fetch_at if last_fetch_at is not None else fetched_at
        )

    def test_refresh_failure_serves_within_max_stale(self):
        team, aud = "example", "aud-uuid-1"
        jwks, token, _ = _make_rsa_jwk_and_token(aud=aud, team=team)
        now = 1_700_000_000.0
        # Past soft TTL, still inside max stale.
        fetched_at = now - (access._JWKS_TTL_SECONDS + 60)
        self.assertLess(now - fetched_at, access._JWKS_MAX_STALE_SECONDS)
        self._seed_jwks_cache(team, jwks, fetched_at=fetched_at, last_fetch_at=fetched_at)

        def _boom(_team):
            raise RuntimeError("access_jwks_unavailable")

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_boom):
            with mock.patch.object(access, "_JWKS_REFRESH_RETRY_BACKOFF_SECONDS", 0):
                got = access.fetch_access_jwks(team, now=now)
        self.assertEqual(set(got), set(jwks))
        diag = access.jwks_auth_diagnostics(now=now)
        self.assertEqual(diag["status"], "degraded")
        self.assertTrue(diag["degraded"])
        self.assertEqual(diag["degraded_reason"], "refresh_failed")
        self.assertGreaterEqual(diag["refresh_failures"], 1)
        # Auth still works from stale cache within max age.
        claims = access.verify_access_jwt(token, team=team, audience=aud, now=now, jwks=got)
        self.assertEqual(claims["email"], "operator@example.com")

    def test_refresh_failure_fail_closed_after_max_stale(self):
        team = "example"
        jwks, _, _ = _make_rsa_jwk_and_token(aud="aud", team=team)
        now = 1_700_000_000.0
        fetched_at = now - (access._JWKS_MAX_STALE_SECONDS + 1)
        self._seed_jwks_cache(team, jwks, fetched_at=fetched_at, last_fetch_at=fetched_at)

        def _boom(_team):
            raise RuntimeError("access_jwks_unavailable")

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_boom):
            with mock.patch.object(access, "_JWKS_REFRESH_RETRY_BACKOFF_SECONDS", 0):
                with self.assertRaisesRegex(RuntimeError, "access_jwks_stale"):
                    access.fetch_access_jwks(team, now=now)
        diag = access.jwks_auth_diagnostics(now=now)
        self.assertEqual(diag["status"], "stale")
        self.assertFalse(diag["within_max_stale"])
        self.assertEqual(diag["degraded_reason"], "max_stale_exceeded")

    def test_bounded_refresh_retries_then_fail_closed_without_cache(self):
        team = "example"
        calls = {"n": 0}

        def _boom(_team):
            calls["n"] += 1
            raise RuntimeError("access_jwks_unavailable")

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_boom):
            with mock.patch.object(access, "_JWKS_REFRESH_RETRY_BACKOFF_SECONDS", 0):
                with self.assertRaisesRegex(RuntimeError, "access_jwks_unavailable"):
                    access.fetch_access_jwks(team, now=1_700_000_000.0)
        self.assertEqual(calls["n"], access._JWKS_REFRESH_MAX_ATTEMPTS)

    def test_key_rotation_picks_up_new_kid(self):
        team, aud = "example", "aud-uuid-1"
        old_jwks, _, _ = _make_rsa_jwk_and_token(aud=aud, team=team, kid="old-kid")
        new_jwks, new_token, _ = _make_rsa_jwk_and_token(aud=aud, team=team, kid="new-kid")
        now = 1_700_000_000.0
        # Soft TTL still valid — force refresh required for unknown kid path.
        self._seed_jwks_cache(
            team, old_jwks, fetched_at=now - 10, last_fetch_at=now - 120
        )
        calls = {"n": 0}

        def _fetch(_team):
            calls["n"] += 1
            return dict(new_jwks)

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_fetch):
            claims = access.verify_access_jwt(new_token, team=team, audience=aud, now=now)
        self.assertEqual(claims["sub"], "sub-new-kid")
        self.assertGreaterEqual(calls["n"], 1)
        self.assertIn("new-kid", access._JWKS_CACHE["keys"])

    def test_revoked_key_rejected_after_successful_refresh(self):
        team, aud = "example", "aud-uuid-1"
        old_jwks, old_token, _ = _make_rsa_jwk_and_token(aud=aud, team=team, kid="revoked-kid")
        new_jwks, _, _ = _make_rsa_jwk_and_token(aud=aud, team=team, kid="current-kid")
        now = 1_700_000_000.0
        # Expire soft TTL so next fetch refreshes (not force).
        self._seed_jwks_cache(
            team,
            old_jwks,
            fetched_at=now - access._JWKS_TTL_SECONDS - 5,
            last_fetch_at=now - 120,
        )

        def _fetch(_team):
            # Cloudflare dropped the revoked kid.
            return dict(new_jwks)

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_fetch):
            with self.assertRaisesRegex(ValueError, "access_jwt_unknown_kid"):
                access.verify_access_jwt(old_token, team=team, audience=aud, now=now)
        self.assertNotIn("revoked-kid", access._JWKS_CACHE["keys"])
        self.assertIn("current-kid", access._JWKS_CACHE["keys"])

    def test_cf_outage_degraded_then_fail_closed(self):
        team, aud = "example", "aud-uuid-1"
        os.environ["JARVIS_CF_ACCESS_TEAM"] = team
        os.environ["JARVIS_CF_ACCESS_AUD"] = aud
        jwks, token, _ = _make_rsa_jwk_and_token(aud=aud, team=team)
        t0 = 1_700_000_000.0
        self._seed_jwks_cache(team, jwks, fetched_at=t0, last_fetch_at=t0)

        def _boom(_team):
            raise RuntimeError("access_jwks_unavailable")

        # Mid-outage: past soft TTL, within max stale → degraded serve.
        mid = t0 + access._JWKS_TTL_SECONDS + 30
        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_boom):
            with mock.patch.object(access, "_JWKS_REFRESH_RETRY_BACKOFF_SECONDS", 0):
                keys = access.fetch_access_jwks(team, now=mid)
                self.assertIn("test-kid-1", keys)
                self.assertTrue(
                    access.cloudflare_access_authorized(
                        {access.ACCESS_JWT_HEADER: token}, now=mid
                    )
                )
        self.assertEqual(access.jwks_auth_diagnostics(now=mid)["status"], "degraded")

        # Past max stale → fail closed (no infinite trusted keys).
        late = t0 + access._JWKS_MAX_STALE_SECONDS + 5
        access._JWKS_CACHE["last_fetch_at"] = mid - 120  # allow another attempt
        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_boom):
            with mock.patch.object(access, "_JWKS_REFRESH_RETRY_BACKOFF_SECONDS", 0):
                with self.assertRaisesRegex(RuntimeError, "access_jwks_stale"):
                    access.fetch_access_jwks(team, now=late)
                self.assertFalse(
                    access.cloudflare_access_authorized(
                        {access.ACCESS_JWT_HEADER: token}, now=late
                    )
                )
        self.assertEqual(access.jwks_auth_diagnostics(now=late)["status"], "stale")

    def test_single_flight_preserved_under_contention(self):
        team = "example"
        jwks, _, _ = _make_rsa_jwk_and_token(aud="aud", team=team, kid="sf-kid")
        now = 1_700_000_000.0
        access.reset_access_jwks_cache()
        barrier = threading.Barrier(3)
        calls = {"n": 0}
        lock = threading.Lock()

        def _slow_fetch(_team):
            with lock:
                calls["n"] += 1
            time.sleep(0.05)
            return dict(jwks)

        results = []
        errors = []

        def _worker():
            barrier.wait(timeout=2)
            try:
                results.append(access.fetch_access_jwks(team, now=now))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        with mock.patch.object(access, "_fetch_jwks_network", side_effect=_slow_fetch):
            with mock.patch.object(access, "_JWKS_REFRESH_RETRY_BACKOFF_SECONDS", 0):
                threads = [threading.Thread(target=_worker) for _ in range(3)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=5)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 3)
        # Single-flight + semaphore: only one network fetch.
        self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
