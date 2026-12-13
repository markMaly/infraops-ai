"""v2.36 must embed recovery_authority / execution_admission into production binaries."""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class UpgradeV236Tests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v236", ROOT / "upgrades" / "upgrade-infraops-v236.py"
        )
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_manifest_lists_236(self):
        manifest = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["latest"], "2.38.1")
        versions = {row["version"] for row in manifest["upgrades"]}
        self.assertIn("2.36", versions)
        self.assertIn("2.37", versions)
        self.assertIn("2.38", versions)
        self.assertIn("2.38.1", versions)

    def test_patch_embeds_authority_symbols(self):
        agent = '{"status":"ok","version":"2.35"}\nclass Handler(\n):\n    pass\n'
        executor = "def decide(ident,action,source='manual'):\n    return {}\n"
        patched_agent = self.mod.patch_agent(agent)
        patched_exec = self.mod.patch_executor(executor)
        self.assertIn('"version":"2.36"', patched_agent)
        self.assertIn("def require_write_authority(", patched_agent)
        self.assertIn("def claim_execution(", patched_agent)
        self.assertIn("def _claim_before_production_write(", patched_agent)
        self.assertIn("def routeros_access_repair_dispatch(", patched_agent)
        self.assertIn("def require_write_authority(", patched_exec)
        self.assertIn("def claim_execution(", patched_exec)
        self.assertIn("def _claim_before_production_write(", patched_exec)


if __name__ == "__main__":
    unittest.main()
