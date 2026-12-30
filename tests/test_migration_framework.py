from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from upgrades.migration_framework import (  # noqa: E402
    Migration,
    discover_migrations,
    execute_migration_plan,
    ledger_snapshot,
    migration_plan,
    validate_all,
    validate_migration_source,
)


class MigrationFrameworkTests(unittest.TestCase):
    def test_discover_migrations_includes_v238(self):
        rows = discover_migrations(ROOT)
        versions = [m.version for m in rows]
        self.assertEqual(versions, sorted(versions))
        self.assertIn(238, versions)
        self.assertIn(2381, versions)
        self.assertTrue(any(m.label == "upgrade-infraops-v238.py" for m in rows))
        self.assertTrue(any(m.label == "upgrade-infraops-v2381.py" for m in rows))
        by_label = {m.label: m for m in rows}
        self.assertEqual(by_label["upgrade-infraops-v238.py"].semver, "2.38")
        self.assertEqual(by_label["upgrade-infraops-v2381.py"].semver, "2.38.1")
        # Semantic order: 2.38 before 2.38.1 (hotfix), never reverse/downgrade order.
        idx238 = versions.index(238)
        idx2381 = versions.index(2381)
        self.assertLess(idx238, idx2381)

    def test_migration_plan_filters_range(self):
        rows = migration_plan(from_version=237, to_version=238, root=ROOT)
        self.assertEqual([m.version for m in rows], [238])
        hotfix = migration_plan(from_version=238, to_version=2381, root=ROOT)
        self.assertEqual([m.version for m in hotfix], [2381])
        # Downgrade window yields no forward migrations.
        self.assertEqual(migration_plan(from_version=2381, to_version=238, root=ROOT), [])

    def test_validate_all_migrations_parse(self):
        errors = validate_all(ROOT)
        self.assertEqual(errors, [])

    def test_checksums_present_for_plan(self):
        rows = migration_plan(from_version=237, to_version=238, root=ROOT)
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0].content_sha256()), 64)

    def test_rejects_script_without_entry_point(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "upgrade-infraops-v900.py"
            path.write_text("VALUE = 1\n", encoding="utf-8")
            errors = validate_migration_source(path)
            self.assertTrue(any("missing_entry_point" in e for e in errors))

    def test_execute_replays_interrupted_started_row(self):
        from contextlib import closing
        import sqlite3
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "upgrade-infraops-v238.py"
            script.write_text("def main():\n    return 0\n", encoding="utf-8")
            migration = Migration(version=238, path=script, label=script.name)
            db = str(Path(tmp) / "ledger.db")
            sha = migration.content_sha256()
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "CREATE TABLE migration_ledger ("
                    "version INTEGER NOT NULL, script TEXT NOT NULL, "
                    "content_sha256 TEXT NOT NULL, status TEXT NOT NULL, "
                    "started REAL NOT NULL, finished REAL, error TEXT, "
                    "PRIMARY KEY (version, content_sha256))"
                )
                conn.execute(
                    "INSERT INTO migration_ledger "
                    "(version,script,content_sha256,status,started,finished,error) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (238, script.name, sha, "started", 1.0, None, None),
                )
            calls = {"n": 0}

            def ok_runner(m: Migration) -> None:
                calls["n"] += 1

            result = execute_migration_plan(
                [migration], database=db, runner=ok_runner, now=2.0, resume=True
            )
            self.assertTrue(result["ok"])
            self.assertEqual(calls["n"], 1)
            rows = ledger_snapshot(db)
            self.assertTrue(any(r["status"] == "completed" for r in rows))

    def test_content_checksum_change_is_a_new_plan_row(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "upgrade-infraops-v238.py"
            script.write_text("def main():\n    return 0\n", encoding="utf-8")
            migration = Migration(version=238, path=script, label=script.name)
            db = str(Path(tmp) / "ledger.db")
            first = execute_migration_plan(
                [migration], database=db, runner=lambda m: None, now=1.0
            )
            self.assertTrue(first["ok"])
            script.write_text("def main():\n    return 1\n", encoding="utf-8")
            changed = Migration(version=238, path=script, label=script.name)
            second = execute_migration_plan(
                [changed], database=db, runner=lambda m: None, now=2.0, resume=True
            )
            self.assertTrue(second["ok"])
            self.assertEqual(len(second["executed"]), 1)

    def test_installer_does_not_call_execute_migration_plan(self):
        """Actual install path is deploy.py prepare/install — framework is preflight/ledger."""
        deploy = (ROOT / "scripts" / "deploy.py").read_text(encoding="utf-8")
        self.assertNotIn("execute_migration_plan", deploy)
        self.assertIn("apply_authorized_live_schema_migration", deploy)
        self.assertIn("reconcile_interrupted_deploy", deploy)
        preflight = (ROOT / "scripts" / "production_preflight.py").read_text(encoding="utf-8")
        self.assertIn("check_migrations", preflight)
        self.assertIn('"migrations": check_migrations()', preflight)

    def test_release_checksums_bind_the_release_and_current_migration_digests(self):
        import json

        from scripts.release_artifacts import build_release_checksums

        checksums = json.loads(
            (ROOT / "deploy" / "release-checksums.json").read_text(encoding="utf-8")
        )
        frozen_scripts = (checksums.get("migrations") or {}).get("scripts") or {}
        self.assertTrue(frozen_scripts, "release-checksums.json must bind migration script digests")
        self.assertEqual(checksums["migrations"]["count"], len(frozen_scripts))
        self.assertRegex(checksums["commit"], r"^[0-9a-f]{40}$")
        for label, metadata in frozen_scripts.items():
            self.assertRegex(metadata["sha256"], r"^[0-9a-f]{64}$", label)
            self.assertEqual(checksums["upgrades"]["upgrades/" + label]["sha256"], metadata["sha256"])

        current = build_release_checksums(repo=ROOT, commit=checksums["commit"])
        discovered = {
            migration.label: {
                "version": migration.version,
                "sha256": migration.content_sha256(),
            }
            for migration in discover_migrations(ROOT)
        }
        self.assertEqual(current["migrations"]["scripts"], discovered)


if __name__ == "__main__":
    unittest.main()
