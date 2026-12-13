from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from upgrades.migration_framework import (  # noqa: E402
    discover_migrations,
    execute_migration_plan,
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
        self.assertTrue(any(m.label == "upgrade-infraops-v238.py" for m in rows))

    def test_migration_plan_filters_range(self):
        rows = migration_plan(from_version=237, to_version=238, root=ROOT)
        self.assertEqual([m.version for m in rows], [238])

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


if __name__ == "__main__":
    unittest.main()
