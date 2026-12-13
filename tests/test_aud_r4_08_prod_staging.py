"""AUD-R4-08: Debian staging kept; prod-equivalent acceptance wired (PR #19)."""
from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPECTED = (
    "sha256:0c319f788d8570f3847c06b8d9df7160b50b78137f902d9ec4f3c847bdf69e7d"
)


class AudR408ProdStagingTests(unittest.TestCase):
    def test_debian_staging_dockerfile_preserved(self):
        text = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
        self.assertIn("python:3.12-slim@", text)
        self.assertIn("AUD-R4-08", text)
        self.assertIn("USER 10001:10001", text)
        self.assertNotIn("cgr.dev/chainguard", text)

    def test_managed_recipe_is_chainguard(self):
        text = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
        self.assertIn("CHAINGUARD_PYTHON_IMAGE", text)
        self.assertIn("cgr.dev/chainguard/python@", text)
        self.assertIn("MANAGED_DOCKERFILE", text)

    def test_accept_script_and_authoritative_digest(self):
        script = ROOT / "scripts" / "aud_r4_08_prod_staging_accept.py"
        self.assertTrue(script.is_file())
        text = script.read_text(encoding="utf-8")
        self.assertIn(EXPECTED.removeprefix("sha256:"), text)
        self.assertIn("tip_rebind", text)
        self.assertIn("INFRAOPS_REQUIRE_AUD_R4_08_CI", text)

    def test_digest_bind_matches_expected_payload(self):
        bind = json.loads(
            (ROOT / "docs" / "aud-r2-02-production-image-digest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(bind.get("image", {}).get("id"), EXPECTED)
        inputs = bind.get("build_inputs") or {}
        self.assertEqual(
            inputs.get("app_py_sha256"),
            "6a600942f58a55ba3e7d2f07b7118a0e56b0411ceb6a91fa43d584c598de46d1",
        )
        self.assertEqual(
            inputs.get("executor_sha256"),
            "03f57c85907928b79617274e445586624af0ccc90a7a1f6e67d54c2a43f73086",
        )

    def test_ci_job_wired(self):
        text = (ROOT / ".github" / "workflows" / "staging-acceptance.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("prod-equivalent-accept:", text)
        self.assertIn("aud_r4_08_prod_staging_accept.py", text)
        self.assertIn("INFRAOPS_REQUIRE_AUD_R4_08_CI", text)
        # Debian staging compose job remains (separate from prod-equivalent).
        self.assertIn("\n  staging:\n", text)
        self.assertIn("staging/docker-compose.yml", text)
        self.assertIn("docker compose -f staging/docker-compose.yml build", text)

    def test_sec_1012_includes_aud_r4_08(self):
        from scripts import sec_1012_contracts as contracts

        result = contracts.review()
        self.assertEqual(result["status"], "PASS", msg=result.get("findings"))
        codes = contracts.check_aud_r4_08_prod_staging()
        self.assertEqual(codes, [])


if __name__ == "__main__":
    unittest.main()
