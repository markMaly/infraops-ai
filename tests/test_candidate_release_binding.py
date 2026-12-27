"""Verify the generated release payload against the candidate binding."""
from __future__ import annotations

import json
import unittest
from pathlib import Path


class Build002BindDigestTests(unittest.TestCase):
	def test_candidate_bind_agent_sha_matches_generator(self):
		import sys

		root = Path(__file__).resolve().parents[1]
		sys.path.insert(0, str(root / "scripts"))
		from release_agent_artifact import generate_release_agent_v2381

		# Authoritative BUILD-003 bind on main must stay frozen (24a1031c…).
		# Feature tips may ship tip-local overrides; stacked Integration tips
		# prefer the tip-local matching generate_release_agent_v2381().
		auth_path = root / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json"
		auth = json.loads(auth_path.read_text(encoding="utf-8"))
		self.assertTrue(
			str((auth.get("build_inputs") or {}).get("app_py_sha256") or "").startswith(
				"24a1031c"
			),
			msg="authoritative BUILD-003 agent bind must remain 24a1031c…",
		)
		self.assertEqual(
			auth.get("exact_image_frozen"),
			"sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
		)
		self.assertFalse(auth.get("overwrites_f98a2ed9"))
		self.assertFalse(auth.get("production_go"))

		tip_local_candidates = []
		for candidate in sorted(
			root.glob("docs/v2381/*-tip-local/aud-r4-08-v2381-candidate-bind.json")
		):
			data = json.loads(candidate.read_text(encoding="utf-8"))
			if data.get("tip_local_only") is True:
				tip_local_candidates.append((candidate, data))
		generated = generate_release_agent_v2381()
		want = str(generated.get("agent_sha256") or "")
		bind_path = auth_path
		bind = auth
		for candidate, data in tip_local_candidates:
			app = str((data.get("build_inputs") or {}).get("app_py_sha256") or "")
			if want and app == want:
				bind_path = candidate
				bind = data
				break
		else:
			if tip_local_candidates:
				bind_path, bind = tip_local_candidates[0]
		self.assertEqual(
			bind["build_inputs"]["app_py_sha256"],
			generated["agent_sha256"],
			msg="active candidate bind (tip-local if present) must match tip generator",
		)
		self.assertEqual(
			bind["build_inputs"]["executor_sha256"],
			generated["executor_sha256"],
		)
		self.assertEqual(
			bind["build_inputs"]["release_content_sha256"],
			generated["release_content_sha256"],
		)
		self.assertEqual(
			bind["exact_image_frozen"],
			"sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
		)
		self.assertFalse(bind.get("overwrites_f98a2ed9"))
		self.assertFalse(bind.get("production_go"))
		if bind_path != auth_path:
			self.assertTrue(bind.get("tip_local_only") is True)
			self.assertEqual(
				bind.get("authoritative_release_bind"),
				"docs/v2381/aud-r4-08-v2381-candidate-bind.json",
			)
			self.assertNotEqual(
				bind["build_inputs"]["app_py_sha256"],
				auth["build_inputs"]["app_py_sha256"],
			)


if __name__ == "__main__":
	unittest.main()
