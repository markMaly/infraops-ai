import unittest

from resolver.qnap_session import redact_credentials, session_contract


class QnapSessionTests(unittest.TestCase):
    def test_bounded_session_lifetime_and_redaction(self):
        active = session_contract(session_id="SID12345678", issued_at=1000, now=1100)
        self.assertTrue(active["alive"])
        self.assertFalse(active["destructive_storage_ops"])
        self.assertFalse(active["production_write_enabled"])
        expired = session_contract(session_id="SID12345678", issued_at=1000, now=1000 + 1801)
        self.assertFalse(expired["alive"])
        self.assertEqual(expired["reason"], "expired")
        redacted = redact_credentials({"user": "admin", "password": "secret", "nested": {"token": "abc"}})
        self.assertEqual(redacted["password"], "[redacted]")
        self.assertEqual(redacted["nested"]["token"], "[redacted]")
        self.assertEqual(redacted["user"], "admin")

    def test_http_transport_rejected(self):
        with self.assertRaises(ValueError):
            session_contract(session_id="SID12345678", issued_at=1, now=2, transport="http")


if __name__ == "__main__":
    unittest.main()
