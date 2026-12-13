"""v2.37 must re-embed tip write-path claim/finalize modules and expose /ready."""
from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class UpgradeV237Tests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "upgrade_v237", ROOT / "upgrades" / "upgrade-infraops-v237.py"
        )
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_manifest_lists_237(self):
        manifest = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["latest"], "2.38.1")
        versions = {row["version"] for row in manifest["upgrades"]}
        self.assertIn("2.37", versions)
        self.assertIn("2.38", versions)
        self.assertIn("2.38.1", versions)

    def test_patch_embeds_claim_bridge_and_ready(self):
        agent = (
            '{"status":"ok","version":"2.36"}\n'
            "class Handler(\n):\n"
            "    def do_GET(self):\n"
            "        pass\n"
            "httpd.serve_forever()\n"
        )
        executor = "def decide(ident,action,source='manual'):\n    return {}\n"
        patched_agent = self.mod.patch_agent(agent)
        patched_exec = self.mod.patch_executor(executor)
        self.assertIn('"version":"2.37"', patched_agent)
        self.assertIn("def _claim_before_production_write(", patched_agent)
        self.assertIn("def claim_execution(", patched_agent)
        self.assertIn("def routeros_access_repair_dispatch(", patched_agent)
        self.assertIn("/ready", patched_agent)
        self.assertIn("effective_runtime", patched_agent)
        self.assertIn("shadow_mode_enforced", patched_agent)
        self.assertIn("def _operating_mode_blocks_mutations(", patched_agent)
        self.assertIn("_infraops_startup_claim_reconciliation()\nhttpd.serve_forever()", patched_agent)
        self.assertGreaterEqual(patched_agent.count("_infraops_startup_claim_reconciliation()"), 2)
        self.assertIn("def _claim_before_production_write(", patched_exec)
        self.assertIn("def routeros_access_repair_dispatch(", patched_exec)
        self.assertIn("def _operating_mode_blocks_mutations(", patched_exec)

    def test_patch_hooks_threading_httpserver_startup_reconcile(self):
        agent = (
            '{"status":"ok","version":"2.36"}\n'
            "class Handler(\n):\n"
            "    def do_GET(self):\n"
            "        pass\n"
            "ThreadingHTTPServer(('0.0.0.0',8090),Handler).serve_forever()\n"
        )
        patched = self.mod.patch_agent(agent)
        self.assertIn(
            "_infraops_startup_claim_reconciliation()\nThreadingHTTPServer((",
            patched,
        )
        self.assertIn("JARVIS_HTTP_BIND", patched)
        self.assertIn("or '127.0.0.1'", patched)
        self.assertNotIn("or '0.0.0.0'", patched)
        self.assertGreaterEqual(patched.count("_infraops_startup_claim_reconciliation()"), 2)


if __name__ == "__main__":
    unittest.main()
