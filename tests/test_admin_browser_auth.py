"""Unit tests for JARVIS browser administrator authentication."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resolver import admin_browser_auth as auth


class AdminBrowserAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="jarvis-auth-")
        base = Path(self.tmp.name)
        self.state = base / "admin.json"
        self.sessions = base / "sessions.sqlite3"
        self.password_file = base / "password"
        self.password_file.write_text("CorrectHorseBatteryStaple!", encoding="utf-8")
        self.env = {
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(self.password_file),
            "JARVIS_ADMIN_STATE_FILE": str(self.state),
            "JARVIS_ADMIN_SESSION_DB": str(self.sessions),
            "JARVIS_SESSION_TTL_HOURS": "12",
            "JARVIS_SESSION_IDLE_TIMEOUT_MINUTES": "30",
            "JARVIS_LOGIN_MAX_ATTEMPTS": "3",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "60",
            # Existing suite: MFA covered in dedicated tests / SecAuthHardeningTests.
            "JARVIS_MFA_REQUIRED": "0",
            "INFRAOPS_INTEGRATION_ADMIN_TOKEN": "x" * 32,
        }
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_init_from_password_file_and_login(self):
        cfg = auth.load_auth_config()
        self.assertFalse(auth.admin_initialized(cfg))
        auth.initialize_from_password_file(config=cfg)
        self.assertTrue(auth.admin_initialized(cfg))
        # Routine re-init does not overwrite.
        before = self.state.read_text(encoding="utf-8")
        self.assertIsNone(auth.initialize_from_password_file(config=cfg))
        self.assertEqual(before, self.state.read_text(encoding="utf-8"))
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!", remote="10.0.0.1")
        self.assertIn("session_id", session)
        self.assertIn("csrf", session)
        row = auth.validate_session(session["session_id"], csrf=session["csrf"], require_csrf=True)
        self.assertEqual(row["username"], "admin")

    def test_invalid_password_and_rate_limit(self):
        auth.initialize_from_password_file()
        with self.assertRaises(auth.AuthDenied):
            auth.authenticate_password("admin", "wrong-password!!", remote="1.2.3.4")
        with self.assertRaises(auth.AuthDenied):
            auth.authenticate_password("admin", "wrong-password!!", remote="1.2.3.4")
        with self.assertRaises(auth.AuthDenied):
            auth.authenticate_password("admin", "wrong-password!!", remote="1.2.3.4")
        with self.assertRaisesRegex(auth.AuthDenied, "too many"):
            auth.authenticate_password("admin", "CorrectHorseBatteryStaple!", remote="1.2.3.4")

    def test_csrf_required_for_mutations(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        self.assertIsNone(
            auth.validate_session(session["session_id"], csrf="bad", require_csrf=True)
        )
        self.assertIsNotNone(
            auth.validate_session(session["session_id"], csrf=None, require_csrf=False)
        )

    def test_logout_revokes_session(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        auth.revoke_session(session["session_id"])
        self.assertIsNone(auth.validate_session(session["session_id"], require_csrf=False))

    def test_password_change_revokes_sessions(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        auth.change_password("admin", "CorrectHorseBatteryStaple!", "NewCorrectHorse!!")
        self.assertIsNone(auth.validate_session(session["session_id"], require_csrf=False))
        auth.authenticate_password("admin", "NewCorrectHorse!!")

    def test_bearer_m2m_preserved(self):
        self.assertTrue(
            auth.bearer_admin_authorized([f"Bearer {'x'*32}"], host_valid=True)
        )
        self.assertFalse(
            auth.bearer_admin_authorized([f"Bearer {'y'*32}"], host_valid=True)
        )
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        self.assertTrue(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=f"{auth.COOKIE_NAME}={session['session_id']}; {auth.CSRF_COOKIE}={session['csrf']}",
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                sec_fetch_site="same-origin",
            )
        )
        self.assertTrue(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[f"Bearer {'x'*32}"],
                cookie_header=None,
                csrf_header=None,
                method="POST",
            )
        )

    def test_csrf_cookie_alone_rejected_for_mutations(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=(
                    f"{auth.COOKIE_NAME}={session['session_id']}; "
                    f"{auth.CSRF_COOKIE}={session['csrf']}"
                ),
                csrf_header=None,
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
            )
        )

    def test_mutation_requires_origin_and_matching_host(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        cookie = f"{auth.COOKIE_NAME}={session['session_id']}"
        # Missing Origin/Host → fail closed.
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=session["csrf"],
                method="POST",
            )
        )
        # Sec-Fetch-Site alone cannot bypass Origin mismatch.
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://evil.example",
                host_header="jarvis.example",
                sec_fetch_site="same-origin",
            )
        )
        # Trusted tunnel host mapping still works.
        self.assertTrue(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="localhost:8080",
                trusted_hosts=["jarvis.example"],
                sec_fetch_site="same-origin",
            )
        )
        # BUG-FR-015: missing / none Sec-Fetch-Site fail-closed for mutations.
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                sec_fetch_site=None,
            )
        )
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                sec_fetch_site="none",
            )
        )
        self.assertFalse(
            auth.origin_matches_host(
                origin_header="https://jarvis.example:9",
                host_header="jarvis.example:8443",
            )
        )

    def test_session_ids_hashed_at_rest(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        import sqlite3

        conn = sqlite3.connect(str(self.sessions))
        try:
            row = conn.execute("SELECT id_hash FROM sessions").fetchone()
            cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
        finally:
            conn.close()
        self.assertIn("id_hash", cols)
        self.assertNotIn("id", cols)
        self.assertIsNotNone(row)
        self.assertNotEqual(row[0], session["session_id"])
        self.assertEqual(row[0], auth._hash_session_id(session["session_id"]))

    def test_persistent_rate_limit_survives_process_dict_clear(self):
        auth.initialize_from_password_file()
        for _ in range(3):
            with self.assertRaises(auth.AuthDenied):
                auth.authenticate_password("admin", "wrong-password!!", remote="9.9.9.9")
        # No in-memory dict anymore — DB-backed limiter must still lock out.
        with self.assertRaisesRegex(auth.AuthDenied, "too many"):
            auth.authenticate_password("admin", "CorrectHorseBatteryStaple!", remote="9.9.9.9")

    def test_open_redirect_rejected(self):
        self.assertEqual(auth.safe_next_path("https://evil.example/"), "/")
        self.assertEqual(auth.safe_next_path("//evil"), "/")
        self.assertEqual(auth.safe_next_path("/settings"), "/settings")
        self.assertEqual(auth.safe_next_path("#incidents"), "#incidents")

    def test_fail_closed_without_init(self):
        self.password_file.unlink()
        with self.assertRaises(auth.AuthConfigError):
            auth.require_auth_ready()

    def test_refuse_overwrite_without_force(self):
        auth.initialize_from_password_file()
        with self.assertRaises(auth.AuthDenied):
            auth.initialize_admin_password("AnotherPassword!!", force=False)

    def test_force_reset_revokes_previous_username_sessions(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        with mock.patch.dict(os.environ, {"JARVIS_ADMIN_USERNAME": "opsadmin"}, clear=False):
            cfg = auth.load_auth_config()
            auth.initialize_admin_password(
                "ReplacementPassword!!",
                config=cfg,
                force=True,
                operator="cli",
            )
        self.assertIsNone(auth.validate_session(session["session_id"], require_csrf=False))


class SecAuthHardeningTests(unittest.TestCase):
    """SEC-02 / SEC-03: TOTP MFA, RBAC deny-by-default, session rotate, recovery."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="jarvis-sec-auth-")
        base = Path(self.tmp.name)
        self.state = base / "admin.json"
        self.sessions = base / "sessions.sqlite3"
        self.password_file = base / "password"
        self.password_file.write_text("CorrectHorseBatteryStaple!", encoding="utf-8")
        self.env = {
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(self.password_file),
            "JARVIS_ADMIN_STATE_FILE": str(self.state),
            "JARVIS_ADMIN_SESSION_DB": str(self.sessions),
            "JARVIS_SESSION_TTL_HOURS": "12",
            "JARVIS_SESSION_IDLE_TIMEOUT_MINUTES": "30",
            "JARVIS_LOGIN_MAX_ATTEMPTS": "5",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "60",
            "JARVIS_MFA_REQUIRED": "1",
            "INFRAOPS_INTEGRATION_ADMIN_TOKEN": "m" * 32,
        }
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def _totp(self) -> str:
        state = json.loads(self.state.read_text(encoding="utf-8"))
        return auth.totp_at(state["totp_secret"])

    def test_mfa_required_and_blocks_password_only(self):
        auth.initialize_from_password_file()
        with self.assertRaises(auth.AuthDenied):
            auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        session = auth.authenticate_password(
            "admin",
            "CorrectHorseBatteryStaple!",
            totp_code=self._totp(),
        )
        self.assertEqual(session["role"], "admin")
        self.assertTrue(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=f"{auth.COOKIE_NAME}={session['session_id']}",
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                sec_fetch_site="same-origin",
                path="/topology",
            )
        )

    def test_viewer_denied_write_and_recovery(self):
        result = auth.initialize_admin_password(
            "CorrectHorseBatteryStaple!",
            force=False,
            operator="cli",
            role="viewer",
        )
        self.assertTrue(result["mfa_enabled"])
        session = auth.authenticate_password(
            "admin",
            "CorrectHorseBatteryStaple!",
            totp_code=self._totp(),
        )
        self.assertEqual(session["role"], "viewer")
        cookie = f"{auth.COOKIE_NAME}={session['session_id']}"
        self.assertTrue(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=None,
                method="GET",
                path="/topology",
            )
        )
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[],
                cookie_header=cookie,
                csrf_header=session["csrf"],
                method="POST",
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
                sec_fetch_site="same-origin",
                path="/resolver",
            )
        )

    def test_machine_bearer_rbac_no_password_recovery_by_default(self):
        auth.initialize_from_password_file()
        self.assertTrue(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[f"Bearer {'m'*32}"],
                cookie_header=None,
                csrf_header=None,
                method="POST",
                path="/resolver",
            )
        )
        self.assertFalse(
            auth.application_admin_authorized(
                host_valid=True,
                authorization_values=[f"Bearer {'m'*32}"],
                cookie_header=None,
                csrf_header=None,
                method="POST",
                path="/auth/recovery",
            )
        )

    def test_session_rotation_revokes_prior_id(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password(
            "admin",
            "CorrectHorseBatteryStaple!",
            totp_code=self._totp(),
        )
        rotated = auth.rotate_session(session["session_id"])
        self.assertIsNotNone(rotated)
        self.assertNotEqual(rotated["session_id"], session["session_id"])
        self.assertIsNone(auth.validate_session(session["session_id"], require_csrf=False))
        self.assertIsNotNone(auth.validate_session(rotated["session_id"], require_csrf=False))

    def test_no_user_enumeration_on_bad_user(self):
        auth.initialize_from_password_file()
        with self.assertRaisesRegex(auth.AuthDenied, "invalid username or password"):
            auth.authenticate_password("nosuch", "CorrectHorseBatteryStaple!", totp_code="000000")

    def test_blocked_default_password(self):
        with self.assertRaises(auth.AuthDenied):
            auth.hash_password("Password123!")  # blocked compact form
        with self.assertRaises(auth.AuthDenied):
            auth.hash_password("adminadmin!!!!")

    def test_auth_survives_new_process_config_reload(self):
        auth.initialize_from_password_file()
        session = auth.authenticate_password(
            "admin",
            "CorrectHorseBatteryStaple!",
            totp_code=self._totp(),
        )
        # Simulate container restart: new config object, same durable session DB + state.
        cfg = auth.load_auth_config()
        row = auth.validate_session(session["session_id"], require_csrf=False, config=cfg)
        self.assertEqual(row["username"], "admin")


if __name__ == "__main__":
    unittest.main()
