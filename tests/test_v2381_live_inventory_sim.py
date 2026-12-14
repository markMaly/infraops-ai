"""FIX-117 — live inventory collection against mock Grafana/Prometheus/MikroTik."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class V2381LiveInventorySimulation(unittest.TestCase):
    def test_mock_stack_collects_and_fresh_sync(self):
        from hermetic_openai_secret import ensure_hermetic_openai_secret
        from scripts.v2381_mock_integrations import (
            run_live_inventory_collection,
            start_mock_stack,
            stop_mock_stack,
        )

        ensure_hermetic_openai_secret()
        import os

        os.environ.setdefault("OPENAI_MODEL", "gpt-test")
        runtime = Path(
            os.environ.get("INFRAOPS_V2381_RUNTIME_DIR")
            or (ROOT / "build" / "v2381-runtime")
        )
        if not (runtime / "app.py").is_file():
            from scripts.v2381_materialize_runtime import materialize

            materialize(runtime)

        stack = start_mock_stack()
        try:
            with tempfile.TemporaryDirectory(prefix="v2381-live-") as tmp:
                db = Path(tmp) / "history.db"
                with sqlite3.connect(str(db)) as conn:
                    conn.executescript(
                        """
                        CREATE TABLE infra_inventory_v221 (
                          source TEXT NOT NULL, entity TEXT NOT NULL, data TEXT NOT NULL,
                          seen REAL NOT NULL, present INTEGER NOT NULL,
                          PRIMARY KEY(source, entity)
                        );
                        CREATE TABLE infra_changes_v221 (
                          source TEXT NOT NULL, entity TEXT NOT NULL, observed REAL NOT NULL,
                          change TEXT NOT NULL, data TEXT NOT NULL
                        );
                        CREATE TABLE infra_sync_v221 (
                          source TEXT PRIMARY KEY, checked REAL NOT NULL, success INTEGER NOT NULL
                        );
                        """
                    )
                # Prove we are not relying on pre-seeded success rows.
                with sqlite3.connect(str(db)) as conn:
                    self.assertEqual(
                        conn.execute("SELECT COUNT(*) FROM infra_sync_v221").fetchone()[0],
                        0,
                    )
                out = run_live_inventory_collection(
                    database=str(db),
                    grafana_url=stack["grafana_url"],
                    prometheus_url=stack["prometheus_url"],
                    mikrotik_url=stack["mikrotik_url"],
                )
                self.assertTrue(out["ok"], out)
                for source in ("grafana", "prometheus", "routeros_enrollment"):
                    self.assertTrue(out["results"][source]["ok"], out)
                    self.assertTrue(out["freshness"][source]["fresh"], out)
                with sqlite3.connect(str(db)) as conn:
                    rows = conn.execute(
                        "SELECT source, success FROM infra_sync_v221 ORDER BY source"
                    ).fetchall()
                self.assertEqual(
                    {r[0] for r in rows},
                    {"grafana", "prometheus", "routeros_enrollment"},
                )
                self.assertTrue(all(r[1] == 1 for r in rows))
        finally:
            stop_mock_stack(stack)


if __name__ == "__main__":
    unittest.main()
