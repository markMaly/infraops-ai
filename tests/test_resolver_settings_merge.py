from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from resolver.domain.resolver_settings_merge import (
    _resolver_settings_from_row,
    merge_resolver_settings,
)

ROOT = Path(__file__).resolve().parents[1]

DEFAULTS = {
    "analysis_model": "gpt-5.4-mini",
    "resolution_model": "gpt-5.4-mini",
    "verification_model": "gpt-4.1-mini",
    "max_attempts": 3,
    "retry_seconds": 3600,
    "verify_seconds": 180,
    "deadline_seconds": 14400,
    "auto_mode": "safe",
    "emergency_stop": False,
    "ai_mode": "local_first",
    "local_model": "",
    "recovery_failure_domains": [],
}


def _load_runtime_twin():
    source = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
    start = source.index("\ndef _resolver_settings_from_row(row):")
    end = source.index("\ndef resolver_settings():", start)
    block = source[start + 1 : end]
    block = re.sub(
        r'^def _resolver_settings_from_row\(row\):\n\t"""[\s\S]*?"""\n',
        "def _resolver_settings_from_row(row):\n",
        block,
        count=1,
    )
    ns: dict = {
        "json": json,
        "RESOLVER_DEFAULTS": dict(DEFAULTS),
    }
    exec(compile(block, "runtime.py", "exec"), ns, ns)
    return ns["_resolver_settings_from_row"]


class ResolverSettingsMergeTests(unittest.TestCase):
    def test_empty_row_engages_emergency_stop(self):
        out = merge_resolver_settings(None, DEFAULTS)
        self.assertTrue(out["emergency_stop"])
        self.assertEqual(out["auto_mode"], "safe")
        self.assertEqual(out["analysis_model"], DEFAULTS["analysis_model"])

    def test_stop_false_preserved(self):
        row = (json.dumps({"emergency_stop": False, "auto_mode": "full"}),)
        out = merge_resolver_settings(row, DEFAULTS)
        self.assertFalse(out["emergency_stop"])
        self.assertEqual(out["auto_mode"], "full")

    def test_missing_or_non_bool_stop_engages(self):
        for payload in ({}, {"emergency_stop": "off"}, {"emergency_stop": 0}):
            out = merge_resolver_settings((json.dumps(payload),), DEFAULTS)
            self.assertTrue(out["emergency_stop"], msg=payload)

    def test_invalid_auto_mode_falls_back_to_safe(self):
        out = merge_resolver_settings(
            (json.dumps({"emergency_stop": True, "auto_mode": "yolo"}),),
            DEFAULTS,
        )
        self.assertEqual(out["auto_mode"], "safe")
        out_missing = merge_resolver_settings(
            (json.dumps({"emergency_stop": True}),),
            DEFAULTS,
        )
        self.assertEqual(out_missing["auto_mode"], DEFAULTS["auto_mode"])

    def test_alias_and_runtime_twin_parity(self):
        runtime_fn = _load_runtime_twin()
        cases = [
            None,
            (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            (json.dumps({"emergency_stop": "no"}),),
            (json.dumps({"auto_mode": "full"}),),
            (json.dumps({"auto_mode": 1, "emergency_stop": True}),),
            ("not-json",),
        ]
        for row in cases:
            package = merge_resolver_settings(row, DEFAULTS)
            twin = runtime_fn(row)
            self.assertEqual(package, twin, msg=row)
            self.assertEqual(_resolver_settings_from_row(row, DEFAULTS), package)


if __name__ == "__main__":
    unittest.main()
