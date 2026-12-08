import unittest

from resolver.qnap_session import SESSION_ID, redact_credentials, session_contract


class QnapSessionTests(unittest.TestCase):
    def test_accepts_short_and_long_qts_sids_without_truncation(self):
        self.assertTrue(SESSION_ID.fullmatch("abc123"))
        self.assertTrue(SESSION_ID.fullmatch("a" * 256))
        self.assertFalse(SESSION_ID.fullmatch("a" * 257))
        active = session_contract(session_id="abc123", issued_at=1000, now=1100)
        self.assertTrue(active["alive"])
        self.assertEqual(active["session_id_redacted"], "abc1…")
        self.assertFalse(active["destructive_storage_ops"])
        self.assertFalse(active["production_write_enabled"])

    def test_absolute_and_idle_expiration(self):
        absolute = session_contract(session_id="SID12345678", issued_at=1000, now=1000 + 1801)
        self.assertFalse(absolute["alive"])
        self.assertEqual(absolute["reason"], "absolute_expired")
        idle = session_contract(
            session_id="SID12345678",
            issued_at=1000,
            last_activity_at=1000,
            now=1000 + 901,
        )
        self.assertFalse(idle["alive"])
        self.assertEqual(idle["reason"], "idle_expired")
        renewed = session_contract(
            session_id="SID12345678",
            issued_at=1000,
            renewed_at=1500,
            last_activity_at=1500,
            now=1600,
        )
        self.assertTrue(renewed["alive"])

    def test_nested_list_redaction(self):
        redacted = redact_credentials(
            {
                "user": "admin",
                "password": "secret",
                "nested": {"token": "abc"},
                "items": [{"sid": "xyz"}, {"ok": True}],
            }
        )
        self.assertEqual(redacted["password"], "[redacted]")
        self.assertEqual(redacted["nested"]["token"], "[redacted]")
        self.assertEqual(redacted["items"][0]["sid"], "[redacted]")
        self.assertEqual(redacted["user"], "admin")

    def test_http_transport_rejected(self):
        with self.assertRaises(ValueError):
            session_contract(session_id="SID12345678", issued_at=1, now=2, transport="http")


if __name__ == "__main__":
    unittest.main()
