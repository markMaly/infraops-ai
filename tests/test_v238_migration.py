"""V2.37 → V2.38 migration + schema admission for intelligent infrastructure."""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from resolver.hybrid_ai_engine import ensure_hybrid_ai_schema
from resolver.intelligent_discovery import ensure_discovery_schema


ROOT = Path(__file__).resolve().parents[1]


class V238MigrationTests(unittest.TestCase):
    def test_manifest_route_includes_238(self):
        manifest = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["latest"], "2.38.1")
        versions = [row["version"] for row in manifest["upgrades"]]
        self.assertIn("2.37", versions)
        self.assertIn("2.38", versions)
        self.assertIn("2.38.1", versions)
        route = []
        current = "2.37"
        by_from = {}
        for row in manifest["upgrades"]:
            for src in row["from"]:
                by_from[src] = row["version"]
        while current in by_from:
            current = by_from[current]
            route.append(current)
        self.assertEqual(route, ["2.38", "2.38.1"])

    def test_schema_migration_creates_v238_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "agent.db")
            # Simulate pre-2.38 empty agent DB.
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute("CREATE TABLE IF NOT EXISTS resolver_cases (id TEXT PRIMARY KEY)")
            hybrid = ensure_hybrid_ai_schema(db)
            discovery = ensure_discovery_schema(db)
            self.assertTrue(hybrid["ok"])
            self.assertTrue(discovery["ok"])
            with closing(sqlite3.connect(db)) as conn, conn:
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
            self.assertIn("hybrid_ai_cache", tables)
            self.assertIn("hybrid_ai_token_usage", tables)
            self.assertIn("intelligent_discovery_inventory", tables)
            # Idempotent re-run.
            self.assertTrue(ensure_hybrid_ai_schema(db)["ok"])
            self.assertTrue(ensure_discovery_schema(db)["ok"])

    def test_upgrade_script_embeds_v238_modules_and_routes(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v238", ROOT / "upgrades" / "upgrade-infraops-v238.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        source = Path(ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
        self.assertIn("hybrid_ai_engine", source)
        self.assertIn("intelligent_discovery", source)
        self.assertIn("infrastructure_assistant", source)
        self.assertIn("/hybrid-ai", source)
        self.assertIn("/intelligent-discovery", source)
        self.assertIn("/infrastructure-assistant", source)
        self.assertIn("/digital-twin-brief", source)
        self.assertIn("twin_brief", source)
        self.assertIn("/control-plane-brief", source)
        self.assertIn("control_plane_brief", source)


if __name__ == "__main__":
    unittest.main()
