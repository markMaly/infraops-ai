"""SEC-13: security monitoring, audit trail, and non-autonomous alerts (isolated)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resolver import admin_browser_auth as auth
from resolver.security_monitoring import (
    SecurityAuditLog,
    activate_security_audit_log,
    deactivate_security_audit_log,
    security_alert_envelope,
)


class Sec13MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sec13-")
        base = Path(self.tmp.name)
        self.audit_db = base / "security-audit.sqlite3"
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
            "JARVIS_LOGIN_MAX_ATTEMPTS": "8",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "60",
            "JARVIS_MFA_REQUIRED": "1",
            "JARVIS_SEC_LOGIN_FAIL_THRESHOLD": "3",
            "JARVIS_SEC_WEBHOOK_FAIL_THRESHOLD": "3",
            "INFRAOPS_INTEGRATION_ADMIN_TOKEN": "x" * 32,
        }
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()
        self.log = activate_security_audit_log(self.audit_db)
        auth.initialize_from_password_file()

    def tearDown(self):
        deactivate_security_audit_log()
        self.patch.stop()
        self.tmp.cleanup()

    def _totp(self) -> str:
        state = json.loads(self.state.read_text(encoding="utf-8"))
        return auth.totp_at(state["totp_secret"])

    def test_auth_success_and_fail_logged(self):
        with self.assertRaises(auth.AuthDenied):
            auth.authenticate_password("admin", "wrong-password!!", remote="10.0.0.9")
        session = auth.authenticate_password(
            "admin",
            "CorrectHorseBatteryStaple!",
            remote="10.0.0.8",
            totp_code=self._totp(),
        )
        self.assertIn("session_id", session)
        events = {row["event"] for row in self.log.recent(limit=20)}
        self.assertIn("admin_login_failed", events)
        self.assertIn("admin_login_success", events)
        # No secrets in payloads.
        blob = json.dumps(self.log.recent(limit=50))
        self.assertNotIn("CorrectHorseBatteryStaple", blob)
        self.assertNotIn("wrong-password", blob)

    def test_authz_failure_and_suspicious_api_alerts(self):
        self.log.append("authz_denied", path="/resolver", remote="1.1.1.1")
        self.log.append("suspicious_api_request", path="/settings", remote="1.1.1.1")
        self.log.append("unauthorized_recovery_denied", target="docker:alloy", remote="1.1.1.1")
        cats = {a["category"] for a in self.log.alerts()}
        self.assertIn("authz_failure", cats)
        self.assertIn("unauthorized_recovery", cats)
        for alert in self.log.alerts():
            self.assertIs(alert["can_trigger_autonomy"], False)
            self.assertEqual(alert["authority"], "none")
            self.assertIs(alert["can_authorize_recovery"], False)

    def test_repeated_login_failures_raise_security_alert(self):
        for _ in range(3):
            with self.assertRaises(auth.AuthDenied):
                auth.authenticate_password("admin", "bad-pass-xxxxx!", remote="9.9.9.9")
        alerts = [a for a in self.log.alerts() if a["category"] == "repeated_login_failures"]
        self.assertTrue(alerts)
        self.assertIs(alerts[-1]["can_trigger_autonomy"], False)

    def test_webhook_abuse_threshold_alert(self):
        for i in range(3):
            self.log.append("webhook_auth_denied", remote="8.8.8.8", attempt=i)
        alerts = [a for a in self.log.alerts() if a["category"] == "webhook_abuse"]
        self.assertTrue(alerts)
        self.assertIs(alerts[-1]["can_clear_emergency_stop"], False)

    def test_tamper_resistant_hash_chain(self):
        self.log.append("admin_login_failed", remote="a")
        self.log.append("admin_login_success", remote="a")
        self.log.append("webhook_auth_denied", remote="b")
        ok = self.log.verify_chain()
        self.assertTrue(ok["ok"])
        # Rewrite must break the chain.
        first = self.log.recent(limit=100)[-1]  # oldest among recent
        # Get actual first seq
        rows = self.log.recent(limit=100)
        seq = min(r["seq"] for r in rows)
        self.assertTrue(self.log.refuse_rewrite(seq, '{"tampered":true}'))
        broken = self.log.verify_chain()
        self.assertFalse(broken["ok"])

    def test_security_alert_envelope_cannot_trigger_autonomy(self):
        alert = security_alert_envelope(
            category="unauthorized_recovery",
            summary="test",
            details={"password": "should-be-stripped", "remote": "1.2.3.4"},
        )
        self.assertNotIn("password", alert["details"])
        self.assertIs(alert["can_trigger_autonomy"], False)
        self.assertIs(alert["mutation_authorized"], False)
        self.assertEqual(alert["authority"], "none")


if __name__ == "__main__":
    unittest.main()
