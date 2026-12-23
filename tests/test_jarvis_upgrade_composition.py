"""Compile and exercise both optional route upgrades without deploying a runtime."""
import runpy
import tempfile
import unittest
from pathlib import Path


def apply_phase(phase, target):
    script = Path(__file__).resolve().parents[1] / "upgrades" / f"upgrade-infraops-v239-phase{phase}.py"
    runpy.run_path(str(script))["apply"](target)


class UpgradeCompositionTests(unittest.TestCase):
    def setUp(self):
        self.target = Path(self.enterContext(tempfile.TemporaryDirectory())) / "runtime.py"

    def test_routes_compose_in_either_order_and_preserve_original_handler(self):
        for route in ("/topology", "/budget"):
            for order in ((3, 10), (10, 3)):
                with self.subTest(route=route, order=order):
                    self.target.write_text(
                        '"""Runtime fixture."""\nfrom __future__ import annotations\n'
                        "import os\nimport json\nclass H:\n    def do_GET(self):\n"
                        f"        if self.path=='{route}':\n            return 'original'\n",
                        encoding="utf-8",
                    )
                    for phase in order:
                        apply_phase(phase, self.target)
                        compile(self.target.read_bytes(), str(self.target), "exec")
                    once = self.target.read_bytes()
                    for phase in reversed(order):
                        apply_phase(phase, self.target)
                    self.assertEqual(self.target.read_bytes(), once)
                    text = once.decode()
                    for marker in ("_twin_path=", "_pux_path=", "import os\n"):
                        self.assertEqual(text.count(marker), 1)
                    ns = {}
                    exec(compile(once, str(self.target), "exec"), ns)
                    handler = ns["H"]()
                    handler.path = route
                    self.assertEqual(handler.do_GET(), "original")

    def test_invalid_generated_source_does_not_replace_input(self):
        for phase in (3, 10):
            with self.subTest(phase=phase):
                original = b"import os\nif True:\n    if True:\n        if self.path=='/budget':\n            pass\n"
                self.target.write_bytes(original)
                with self.assertRaises(SyntaxError):
                    apply_phase(phase, self.target)
                self.assertEqual(self.target.read_bytes(), original)

    def test_runtime_without_global_os_keeps_future_and_routes(self):
        self.target.write_text(
            '"""Fixture."""\nfrom __future__ import annotations\n'
            "class H:\n    command = 'GET'\n    def valid(self): return False\n"
            "    def respond(self, status, payload): return status\n"
            "    def do_GET(self):\n        if self.path=='/budget':\n            return 200\n",
            encoding="utf-8",
        )
        for phase in (3, 10):
            apply_phase(phase, self.target)
        ns = {}
        exec(compile(self.target.read_bytes(), str(self.target), "exec"), ns)
        self.assertEqual(ns["__doc__"], "Fixture.")
        handler = ns["H"]()
        handler.path = "/api/digital-twin/graph"
        self.assertEqual(handler.do_GET(), 403)
        handler.path = "/api/premium-ux/missing"
        self.assertEqual(handler.do_GET(), 404)
