"""Generated handler accepts same-origin workspace mutations on the serving host."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load():
    path = ROOT / "upgrades" / "upgrade-infraops-v2381.py"
    spec = importlib.util.spec_from_file_location("upgrade_v2381_mutation_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BrowserMutationOriginTests(unittest.TestCase):
    def test_gate_allows_workspace_paths_and_same_origin_host(self):
        module = _load()
        patched = module._fix_browser_mutation_gate(module._POST_GATE_OLD)
        self.assertIn("origin_matches_host", patched)
        self.assertIn("/operations-workspace", patched)
        self.assertIn("_post_path=self.path.split('?',1)[0]", patched)
        self.assertNotIn("self.path not in", patched)
        self.assertEqual(module._fix_browser_mutation_gate(patched), patched)

    def test_foreign_origin_still_requires_host_match(self):
        module = _load()
        patched = module._fix_browser_mutation_gate(module._POST_GATE_OLD)
        self.assertIn("not _origin_ok", patched)
        self.assertNotIn("Access-Control-Allow-Origin", patched)
