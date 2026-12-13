"""AUD-R5-01 — flatten must be text-preserving across CPython 3.12 micros.

CI floated setup-python ``3.12`` → 3.12.16 while the freeze bind was generated
under 3.12.3. ``ast.unparse`` changed f-string quote style inside the rewritten
``daily_briefing`` embed and flipped ``agent_sha256`` (identity gate correctly
failed). This suite locks the text-preserving rewrite and documents the hermetic
micro pin.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load_v238():
    path = ROOT / "upgrades" / "upgrade-infraops-v238.py"
    spec = importlib.util.spec_from_file_location("upgrade_v238_aud_r5_01", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class AudR501FlattenReproTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v238 = _load_v238()

    def test_rewrite_preserves_original_fstring_quotes(self):
        sample = (
            "from datetime import datetime, timedelta\n"
            "def build(question, window):\n"
            "    lines = [f'Briefing: {question}', f\"Window ({window['timezone']})\"]\n"
            "    return datetime.fromtimestamp(0) + timedelta(hours=1), lines\n"
        )
        flat = self.v238.flatten_module(sample)
        self.assertIn("import datetime\n", flat)
        self.assertIn("from datetime import timedelta\n", flat)
        # Original mixed quotes must survive (would flip under ast.unparse 3.12.3↔3.12.16).
        self.assertIn("f'Briefing: {question}'", flat)
        self.assertIn('f"Window ({window[\'timezone\']})"', flat)
        self.assertIn("datetime.datetime.fromtimestamp", flat)
        compile(flat, "aud-r5-01-flat", "exec")

    def test_rewrite_function_has_no_unparse_call(self):
        src = Path(self.v238.__file__).read_text(encoding="utf-8")
        start = src.index("def _rewrite_stdlib_self_shadow_imports")
        end = src.index("\ndef flatten_module")
        body = src[start:end]
        self.assertIn("AUD-R5-01", body)
        # Docstring may mention ast.unparse; executable call must not exist.
        self.assertIsNone(re.search(r"(?<!`)ast\.unparse\s*\(", body))

    def test_hermetic_micro_documented(self):
        from scripts.release_agent_artifact import HERMETIC_CPYTHON_MICRO

        self.assertEqual(HERMETIC_CPYTHON_MICRO, "3.12.3")
        wf = (ROOT / ".github" / "workflows" / "staging-acceptance.yml").read_text(
            encoding="utf-8"
        )
        self.assertGreaterEqual(wf.count('python-version: "3.12.3"'), 2)
        m610 = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("python-version: '3.12.3'", m610)

    def test_double_flatten_identical(self):
        raw = (ROOT / "resolver" / "application" / "use_cases" / "daily_briefing.py").read_text(
            encoding="utf-8"
        )
        a = self.v238.flatten_module(raw)
        b = self.v238.flatten_module(raw)
        self.assertEqual(a, b)
        self.assertEqual(hashlib.sha256(a.encode()).hexdigest(), hashlib.sha256(b.encode()).hexdigest())
        self.assertNotIn("from datetime import datetime", a)
        tree = ast.parse(a)
        self.assertNotIn("datetime", self.v238._self_shadowing_stdlib_imports(tree))


if __name__ == "__main__":
    unittest.main()
