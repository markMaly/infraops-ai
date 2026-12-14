"""FIX-127 — CI harness vs UID 10001 SQLite identity / ACL / trust regression.

Covers:
- fixture resolver_heartbeat schema accepts runtime 4-value INSERT
- setfacl + 0600 restore keeps trusted_agent_database true (mask cleared)
- host DB ops as AGENT_UID (setuid) can open agent-owned 0600 DB without chown
- WAL/SHM sidecars remain owner-only after agent-uid write
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"
AGENT_UID = 10001
AGENT_GID = 10001


def _sudo_ok() -> bool:
    return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


class V2381FixtureSeeds(unittest.TestCase):
    def test_fixture_heartbeat_accepts_four_value_insert(self):
        with tempfile.TemporaryDirectory(prefix="v2381-hb-") as tmp:
            db = Path(tmp) / "history.db"
            with sqlite3.connect(str(db)) as conn:
                conn.executescript(FIXTURE.read_text(encoding="utf-8"))
                conn.execute(
                    "INSERT INTO resolver_heartbeat VALUES (?,?,?,?) "
                    "ON CONFLICT(worker) DO UPDATE SET status=excluded.status,"
                    "updated=excluded.updated,"
                    "errors=CASE WHEN excluded.status='error' THEN errors+1 "
                    "WHEN excluded.status='ok' THEN 0 ELSE errors END",
                    ("jira", "ok", 1.0, 0),
                )
                row = conn.execute(
                    "SELECT worker,status,errors FROM resolver_heartbeat WHERE worker='jira'"
                ).fetchone()
            self.assertEqual(row, ("jira", "ok", 0))

    def test_fixture_operator_config_seeds_are_non_none(self):
        """FIX-131: overlay seeds must be present — None is not success."""
        required = (
            "INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED",
            "INFRAOPS_MIKROTIK_POE_ENABLED",
            "INFRAOPS_CONTINUOUS_INSPECTION_ENABLED",
            "INFRAOPS_REMOTE_SITE_AGENT_ENABLED",
            "INFRAOPS_MIKROTIK_PORT_RECOVERY_ENROLLMENT",
            "INFRAOPS_MIKROTIK_POE_ENROLLMENT",
            "INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT",
            "INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT",
        )
        with tempfile.TemporaryDirectory(prefix="v2381-oc-") as tmp:
            db = Path(tmp) / "history.db"
            with sqlite3.connect(str(db)) as conn:
                conn.executescript(FIXTURE.read_text(encoding="utf-8"))
                rows = {
                    r[0]: r[1]
                    for r in conn.execute("SELECT key,value FROM operator_config")
                }
            for key in required:
                self.assertIn(key, rows)
                self.assertIsNotNone(rows[key])
                self.assertNotEqual(rows[key], "")
            self.assertEqual(rows["INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED"], "1")
            self.assertIn("physical_acceptance", rows["INFRAOPS_MIKROTIK_PORT_RECOVERY_ENROLLMENT"])


@unittest.skipUnless(_sudo_ok(), "sudo required for UID 10001 ownership probes")
class V2381HostDbIdentity(unittest.TestCase):
    def test_agent_uid_sqlite_and_trust_after_acl_mode_restore(self):
        import sys

        sys.path.insert(0, str(ROOT / "tests"))
        sys.path.insert(0, str(ROOT))
        from resolver.executor_guard import trusted_agent_database
        from scripts.v2381_prod_container_e2e import (
            _db_trust_sidecars,
            _grant_runner_acl,
            _run_as_agent_uid,
        )

        tmp = Path(tempfile.mkdtemp(prefix="v2381-id-"))
        try:
            os.chmod(tmp, 0o755)  # agent setuid must traverse harness fixture root
            data = tmp / "data"
            data.mkdir()
            db = data / "history.db"
            with sqlite3.connect(str(db)) as conn:
                conn.executescript(FIXTURE.read_text(encoding="utf-8"))
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("CREATE TABLE IF NOT EXISTS t(x INTEGER)")
                conn.execute("INSERT INTO t VALUES (1)")
                conn.commit()
            os.chmod(db, 0o600)
            subprocess.run(
                ["sudo", "chown", "-R", f"{AGENT_UID}:{AGENT_GID}", str(data)],
                check=True,
                capture_output=True,
            )
            acl = _grant_runner_acl(data)
            self.assertTrue(acl.get("ok"), acl)
            # Modes restored to 0750/0600 — trust must hold for agent UID.
            prev = os.environ.get("INFRAOPS_AGENT_DATABASE_UID")
            os.environ["INFRAOPS_AGENT_DATABASE_UID"] = str(AGENT_UID)
            try:
                self.assertTrue(trusted_agent_database(db.resolve()), "trust after ACL restore")
            finally:
                if prev is None:
                    os.environ.pop("INFRAOPS_AGENT_DATABASE_UID", None)
                else:
                    os.environ["INFRAOPS_AGENT_DATABASE_UID"] = prev

            # Runner cannot open 0600 agent DB once ACL mask is cleared.
            with self.assertRaises(sqlite3.OperationalError):
                sqlite3.connect(str(db)).close()

            # Correct identity: setuid 10001 can read/write without chown-away.
            proc = _run_as_agent_uid(
                "import sqlite3\n"
                f"c=sqlite3.connect({str(db)!r})\n"
                "c.execute('INSERT INTO t VALUES (2)')\n"
                "c.commit(); print(c.execute('SELECT COUNT(*) FROM t').fetchone()[0]); c.close()\n"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual((proc.stdout or "").strip().splitlines()[-1], "2")

            trust = _db_trust_sidecars(db)
            self.assertTrue(trust.get("ok"), trust)
            self.assertTrue(trust.get("entries", {}).get("db", {}).get("trusted"))
        finally:
            subprocess.run(["sudo", "rm", "-rf", str(tmp)], capture_output=True)


if __name__ == "__main__":
    unittest.main()
