"""Static UI contracts for JARVIS login + no browser API-token unlock."""
from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "ui" / "index.html"


class JarvisLoginUiContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = INDEX.read_text(encoding="utf-8")

    def test_no_unlock_api_button(self):
        self.assertNotIn("Unlock / lock API", self.html)
        self.assertNotIn("Unlock administrator", self.html)
        self.assertNotIn("applicationAdminToken", self.html)

    def test_login_gate_present(self):
        self.assertIn("login-gate", self.html)
        self.assertIn("Infrastructure Management", self.html)
        self.assertIn("/auth/login", self.html)
        self.assertIn("ensureSession", self.html)
        self.assertIn("X-Jarvis-CSRF", self.html)

    def test_grouped_navigation(self):
        self.assertIn("Operations", self.html)
        self.assertIn("Intelligence", self.html)
        self.assertIn("Management", self.html)

    def test_credentials_same_origin(self):
        self.assertIn("credentials:'same-origin'", self.html)
        self.assertNotIn("localStorage.setItem('token'", self.html)


if __name__ == "__main__":
    unittest.main()
