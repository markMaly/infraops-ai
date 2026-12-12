from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from upgrades.migration_framework import (  # noqa: E402
    discover_migrations,
    migration_plan,
    validate_all,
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


if __name__ == "__main__":
    unittest.main()
