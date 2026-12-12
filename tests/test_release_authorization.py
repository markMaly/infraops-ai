"""Phase VIII: exact-SHA release authorization."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import release_authorization as auth


class ReleaseAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "auth.json"

    def test_write_and_verify_match(self):
        commit = "a" * 40
        payload = auth.write_authorization(
            self.path, commit=commit, operator="operator@nuc", scope="software_install_only"
        )
        self.assertEqual(payload["authorized_commit"], commit)
        self.assertFalse(payload["physical_writes"])
        if os.name == "posix":
            mode = self.path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)
        result = auth.verify_candidate_authorized(self.path, commit)
        self.assertTrue(result["authorized"])
        self.assertEqual(result["scope"], "software_install_only")

    def test_mismatch_and_denied_scope(self):
        commit = "b" * 40
        auth.write_authorization(self.path, commit=commit, operator="op", scope="denied", force=True)
        # rewrite with denied after force
        import time

        self.path.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "authorized_commit": commit,
                    "authorized_by": "op",
                    "authorized_at": time.time(),
                    "scope": "denied",
                    "physical_writes": False,
                }
            ),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        denied = auth.verify_candidate_authorized(self.path, commit)
        self.assertFalse(denied["authorized"])
        self.assertEqual(denied["reason"], "scope_denied")
        mismatch = auth.verify_candidate_authorized(self.path, "c" * 40)
        self.assertEqual(mismatch["reason"], "commit_mismatch")

    def test_physical_writes_rejected(self):
        commit = "d" * 40
        self.path.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "authorized_commit": commit,
                    "authorized_by": "op",
                    "authorized_at": 1,
                    "scope": "software_install_only",
                    "physical_writes": True,
                }
            ),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        with self.assertRaises(ValueError):
            auth.load_authorization(self.path)

    def test_expired_authorization_rejected(self):
        commit = "e" * 40
        auth.write_authorization(self.path, commit=commit, operator="op")
        payload = json.loads(self.path.read_text(encoding="utf-8"))
        payload["authorized_at"] = 1
        self.path.write_text(json.dumps(payload), encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        result = auth.verify_candidate_authorized(self.path, commit, now=10**9)
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "authorization_expired")

    def test_observe_only_never_authorizes_software_install(self):
        commit = "f" * 40
        import time

        self.path.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "authorized_commit": commit,
                    "authorized_by": "op",
                    "authorized_at": time.time(),
                    "scope": "observe_only",
                    "physical_writes": False,
                }
            ),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        result = auth.verify_candidate_authorized(self.path, commit)
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "scope_not_software_install")

    def test_future_timestamp_rejected(self):
        commit = "1" * 40
        import time

        now = time.time()
        self.path.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "authorized_commit": commit,
                    "authorized_by": "op",
                    "authorized_at": now + 3600,
                    "scope": "software_install_only",
                    "physical_writes": False,
                }
            ),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        result = auth.verify_candidate_authorized(self.path, commit, now=now)
        self.assertFalse(result["authorized"])
        self.assertEqual(result["reason"], "authorization_timestamp_in_future")

    def test_load_rejects_relative_world_readable_and_bad_payload(self):
        with self.assertRaisesRegex(ValueError, "authorization_path_must_be_absolute"):
            auth.load_authorization(Path("auth.json"))
        self.path.write_text("{}", encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.path, 0o644)
            with self.assertRaisesRegex(ValueError, "authorization_not_private"):
                auth.load_authorization(self.path)
            os.chmod(self.path, 0o600)
        self.path.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "authorization_invalid_size"):
            auth.load_authorization(self.path)
        self.path.write_text('{"schema":2}', encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(ValueError, "authorization_invalid_schema"):
            auth.load_authorization(self.path)

    def test_write_rejects_invalid_inputs_and_cli_roundtrip(self):
        with self.assertRaisesRegex(ValueError, "commit_sha_required"):
            auth.write_authorization(self.path, commit="nope", operator="op", force=True)
        with self.assertRaisesRegex(ValueError, "invalid_scope"):
            auth.write_authorization(self.path, commit="a" * 40, operator="op", scope="physical", force=True)
        with self.assertRaisesRegex(ValueError, "operator_required"):
            auth.write_authorization(self.path, commit="a" * 40, operator="", force=True)
        with self.assertRaisesRegex(ValueError, "authorization_path_must_be_absolute"):
            auth.write_authorization(Path("rel.json"), commit="a" * 40, operator="op", force=True)
        auth.write_authorization(self.path, commit="a" * 40, operator="op", force=True)
        with self.assertRaisesRegex(ValueError, "authorization_exists"):
            auth.write_authorization(self.path, commit="a" * 40, operator="op", force=False)
        with mock.patch(
            "sys.argv",
            ["release_authorization", "verify", "--path", str(self.path), "--candidate", "a" * 40],
        ):
            self.assertEqual(auth.main(), 0)
        with mock.patch(
            "sys.argv",
            ["release_authorization", "verify", "--path", str(self.path), "--candidate", "b" * 40],
        ):
            self.assertEqual(auth.main(), 1)


if __name__ == "__main__":
    unittest.main()
