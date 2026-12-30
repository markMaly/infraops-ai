"""Regression tests for bounded, secret-free acceptance diagnostics."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.collect_acceptance_diagnostics import main


class AcceptanceDiagnosticsTests(unittest.TestCase):
	def test_collects_allowlisted_json_and_hashes_without_raw_content(self):
		with tempfile.TemporaryDirectory() as tmp:
			root = Path(tmp)
			(root / "docs").mkdir()
			(root / "docs" / "evidence.json").write_text(
				json.dumps({"status": "FAIL", "failed_stage": "build", "secret": "do-not-publish"}),
				encoding="utf-8",
			)
			output = root / "diagnostics.json"
			with mock.patch("scripts.collect_acceptance_diagnostics.Path.cwd", return_value=root), mock.patch(
				"sys.argv",
				["collect_acceptance_diagnostics.py", "--job", "test", "--output", str(output)],
			):
				self.assertEqual(main(), 0)
			report = json.loads(output.read_text(encoding="utf-8"))
			entry = report["evidence"]["docs/evidence.json"]
			self.assertEqual(entry["summary"], {"failed_stage": "build", "status": "FAIL"})
			self.assertNotIn("do-not-publish", output.read_text(encoding="utf-8"))
			self.assertEqual(len(entry["sha256"]), 64)

	def test_missing_tools_are_reported_without_failing_collection(self):
		with tempfile.TemporaryDirectory() as tmp:
			output = Path(tmp) / "diagnostics.json"
			with mock.patch("scripts.collect_acceptance_diagnostics.command_output", return_value="unavailable:FileNotFoundError"), mock.patch(
				"sys.argv",
				["collect_acceptance_diagnostics.py", "--job", "test", "--output", str(output)],
			):
				self.assertEqual(main(), 0)
			report = json.loads(output.read_text(encoding="utf-8"))
			self.assertEqual(report["docker"], "unavailable:FileNotFoundError")


if __name__ == "__main__":
	unittest.main()
