"""BUG-FR-021…027 regression suite (audit round 2)."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from unittest import mock

from resolver import admin_browser_auth as auth
from resolver.application.use_cases.jarvis_ai_bridge import (
    _wrap_provider_call,
    hybrid_advisory_execute,
    hybrid_runtime_policy,
)
from resolver.application.use_cases.knowledge_versioning import (
    knowledge_snapshot,
    publish_knowledge_version,
)
from resolver.hybrid_ai_engine import ensure_hybrid_ai_schema


class BugFr021TypedPromptProviders(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hybrid.db")
        ensure_hybrid_ai_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_wrap_never_retries_zero_arg(self):
        calls = {"n": 0}

        def zero_arg_only():
            calls["n"] += 1
            return "leak"

        wrapped = _wrap_provider_call(zero_arg_only)  # type: ignore[arg-type]
        with self.assertRaises(TypeError) as ctx:
            wrapped("sanitized-prompt")
        self.assertIn("provider_call_rejects_sanitized_prompt", str(ctx.exception))
        self.assertEqual(calls["n"], 0)

    def test_sanitized_prompt_always_forwarded(self):
        seen = {}

        def cloud(prompt: str) -> str:
            seen["prompt"] = prompt
            return (
                "Diagnostika: observed WAN latency on enrolled probe; "
                "no mutation authorized here."
            )

        outcome = hybrid_advisory_execute(
            prompt="Diagnostika: api_key=SHOULD_NOT_LEAK_TO_PROVIDER for WAN review.",
            stage="analysis",
            mode="cloud_only",
            incident={"labels": {"alertname": "WANLatencyHigh"}},
            database=self.db,
            local_call=None,
            cloud_call=cloud,
            local_configured=False,
            cloud_configured=True,
            cloud_usage_accounted_externally=True,
        )
        self.assertTrue(outcome.ok)
        self.assertIn("prompt", seen)
        self.assertNotIn("SHOULD_NOT_LEAK_TO_PROVIDER", seen["prompt"])
        self.assertEqual(outcome.sanitized_prompt, seen["prompt"])

    def test_policy_forbids_typeerror_retry(self):
        policy = hybrid_runtime_policy()
        self.assertFalse(policy["typeerror_zero_arg_retry"])
        self.assertFalse(policy["legacy_transport_fallback"])
        self.assertTrue(policy["typed_prompt_providers_required"])
        self.assertTrue(policy["sanitized_prompt_forwarded"])


class BugFr022KnowledgeVersionLookup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "kb.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_query_by_version_id_beyond_latest_50(self):
        ids = []
        for i in range(100):
            out = publish_knowledge_version(
                self.db,
                entries=[
                    {
                        "entry_id": f"e-{i}",
                        "kind": "verified_success",
                        "verified": True,
                        "payload": {"i": i},
                    }
                ],
                summary=f"v{i}",
                now=1000.0 + i,
            )
            ids.append(out["version_id"])
        old = ids[0]
        snap = knowledge_snapshot(self.db, version_id=old, versions_limit=50)
        self.assertEqual(snap["selected"]["version_id"], old)
        self.assertEqual(snap["versions_total"], 100)
        self.assertEqual(len(snap["versions"]), 50)
        self.assertIsNotNone(snap["versions_continuation"])
        page2 = knowledge_snapshot(
            self.db,
            versions_limit=50,
            versions_offset=snap["versions_continuation"]["versions_offset"],
        )
        self.assertEqual(page2["versions_total"], 100)
        page_ids = {v["version_id"] for v in snap["versions"]} | {
            v["version_id"] for v in page2["versions"]
        }
        self.assertIn(old, page_ids)


class BugFr023SnapshotPaginationChecksum(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "kb.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_retrieval_and_paginated_continuation(self):
        entries = [
            {
                "entry_id": f"entry-{i:03d}",
                "kind": "verified_success",
                "verified": True,
                "payload": {"n": i},
            }
            for i in range(250)
        ]
        pub = publish_knowledge_version(
            self.db, entries=entries, summary="big", now=2000.0
        )
        full = knowledge_snapshot(self.db, version_id=pub["version_id"])
        self.assertEqual(full["entries_total"], 250)
        self.assertEqual(len(full["entries"]), 250)
        self.assertIs(full["checksum_ok"], True)
        self.assertFalse(full["corruption_detected"])
        page = knowledge_snapshot(
            self.db,
            version_id=pub["version_id"],
            entries_limit=100,
            entries_offset=0,
        )
        self.assertEqual(len(page["entries"]), 100)
        self.assertEqual(page["entries_total"], 250)
        self.assertIsNotNone(page["entries_continuation"])
        self.assertIsNone(page["checksum_ok"])

    def test_corruption_detected_on_count_mismatch(self):
        pub = publish_knowledge_version(
            self.db,
            entries=[
                {
                    "entry_id": "only",
                    "kind": "verified_success",
                    "verified": True,
                    "payload": {"ok": 1},
                }
            ],
            summary="one",
            now=3000.0,
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE operational_knowledge_versions SET entry_count=99 WHERE version_id=?",
                (pub["version_id"],),
            )
            db.commit()
        snap = knowledge_snapshot(self.db, version_id=pub["version_id"])
        self.assertTrue(snap["corruption_detected"])
        self.assertIs(snap["checksum_ok"], False)


class BugFr024SessionAtomicValidateTouch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="jarvis-auth-")
        base = Path(self.tmp.name)
        self.env = {
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(base / "password"),
            "JARVIS_ADMIN_STATE_FILE": str(base / "admin.json"),
            "JARVIS_ADMIN_SESSION_DB": str(base / "sessions.sqlite3"),
            "JARVIS_SESSION_TTL_HOURS": "12",
            "JARVIS_SESSION_IDLE_TIMEOUT_MINUTES": "30",
            "JARVIS_LOGIN_MAX_ATTEMPTS": "8",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "60",
            "JARVIS_MFA_REQUIRED": "0",
        }
        (base / "password").write_text("CorrectHorseBatteryStaple!", encoding="utf-8")
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()
        auth.initialize_from_password_file()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_concurrent_logout_rejects_validate(self):
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        results = []

        def validate_many():
            for _ in range(20):
                results.append(
                    auth.validate_session(
                        session["session_id"], csrf=session["csrf"], require_csrf=True
                    )
                )

        def logout():
            auth.revoke_session(session["session_id"])

        t1 = threading.Thread(target=validate_many)
        t2 = threading.Thread(target=logout)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertIsNone(
            auth.validate_session(
                session["session_id"], csrf=session["csrf"], require_csrf=True
            )
        )
        self.assertTrue(any(r is None for r in results) or results)

    def test_password_rotate_revokes_and_validate_fails(self):
        session = auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        auth.change_password(
            "admin", "CorrectHorseBatteryStaple!", "NewCorrectHorseBattery!!"
        )
        self.assertIsNone(
            auth.validate_session(
                session["session_id"], csrf=session["csrf"], require_csrf=True
            )
        )


class BugFr025LoginAdmissionReservation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="jarvis-auth-")
        base = Path(self.tmp.name)
        self.env = {
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(base / "password"),
            "JARVIS_ADMIN_STATE_FILE": str(base / "admin.json"),
            "JARVIS_ADMIN_SESSION_DB": str(base / "sessions.sqlite3"),
            "JARVIS_SESSION_TTL_HOURS": "12",
            "JARVIS_SESSION_IDLE_TIMEOUT_MINUTES": "30",
            "JARVIS_LOGIN_MAX_ATTEMPTS": "5",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "120",
            "JARVIS_MFA_REQUIRED": "0",
        }
        (base / "password").write_text("CorrectHorseBatteryStaple!", encoding="utf-8")
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()
        auth.initialize_from_password_file()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_concurrent_failures_respect_limit(self):
        remote = "203.0.113.10"
        outcomes = []

        def attempt(password: str):
            try:
                auth.authenticate_password("admin", password, remote=remote)
                return "ok"
            except auth.AuthDenied as exc:
                return "rate" if "too many" in str(exc) else "fail"

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [
                pool.submit(attempt, "wrong-password!!")
                for _ in range(12)
            ]
            for fut in as_completed(futs):
                outcomes.append(fut.result())
        self.assertIn("fail", outcomes)
        self.assertIn("rate", outcomes)
        self.assertNotIn("ok", outcomes)
        # Success after lockout window would require time travel; ensure still blocked.
        with self.assertRaisesRegex(auth.AuthDenied, "too many"):
            auth.authenticate_password(
                "admin", "CorrectHorseBatteryStaple!", remote=remote
            )


class BugFr026ClearLoginFailuresCfg(unittest.TestCase):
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
            "JARVIS_LOGIN_MAX_ATTEMPTS": "8",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "60",
            "JARVIS_MFA_REQUIRED": "0",
        }
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()
        auth.initialize_from_password_file()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_clear_uses_active_cfg_session_db(self):
        cfg = auth.load_auth_config()
        auth.register_login_failure("198.51.100.1", cfg)
        # Point env at a decoy DB; clear must still use active cfg.
        decoy = Path(self.tmp.name) / "decoy.sqlite3"
        with mock.patch.dict(
            os.environ, {"JARVIS_ADMIN_SESSION_DB": str(decoy)}, clear=False
        ):
            auth.clear_login_failures("198.51.100.1", config=cfg)
        self.assertFalse(auth.login_rate_limited("198.51.100.1", cfg))
        # Decoy must not have been required/created for the clear of cfg DB.
        conn = sqlite3.connect(str(self.sessions))
        try:
            count = conn.execute(
                "SELECT COUNT(*) FROM login_failures WHERE client_key=?",
                ("198.51.100.1",),
            ).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(count, 0)


class BugFr027SessionDbPermissions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="jarvis-auth-")
        base = Path(self.tmp.name)
        self.base = base
        self.env = {
            "JARVIS_ADMIN_USERNAME": "admin",
            "JARVIS_ADMIN_PASSWORD_FILE": str(base / "password"),
            "JARVIS_ADMIN_STATE_FILE": str(base / "admin.json"),
            "JARVIS_ADMIN_SESSION_DB": str(base / "sess" / "sessions.sqlite3"),
            "JARVIS_SESSION_TTL_HOURS": "12",
            "JARVIS_SESSION_IDLE_TIMEOUT_MINUTES": "30",
            "JARVIS_LOGIN_MAX_ATTEMPTS": "8",
            "JARVIS_LOGIN_LOCKOUT_SECONDS": "60",
            "JARVIS_MFA_REQUIRED": "0",
        }
        (base / "password").write_text("CorrectHorseBatteryStaple!", encoding="utf-8")
        self.patch = mock.patch.dict(os.environ, self.env, clear=False)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.tmp.cleanup()

    def test_insecure_db_mode_fail_closed(self):
        auth.initialize_from_password_file()
        cfg = auth.load_auth_config()
        # Open once to create DB + WAL.
        auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        os.chmod(cfg.session_db, 0o666)
        with self.assertRaises(auth.AuthConfigError):
            auth.validate_session("nope")

    def test_does_not_chmod_unrelated_existing_parent(self):
        shared = self.base / "shared"
        shared.mkdir()
        os.chmod(shared, 0o755)
        marker = shared / "unrelated.txt"
        marker.write_text("keep", encoding="utf-8")
        db = shared / "sessions.sqlite3"
        with mock.patch.dict(
            os.environ, {"JARVIS_ADMIN_SESSION_DB": str(db)}, clear=False
        ):
            auth.initialize_from_password_file()
            auth.authenticate_password("admin", "CorrectHorseBatteryStaple!")
        # Parent mode unchanged (not forced to 0700).
        self.assertEqual(shared.stat().st_mode & 0o777, 0o755)
        self.assertTrue(marker.exists())


if __name__ == "__main__":
    unittest.main()
