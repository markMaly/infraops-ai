"""Static contracts for sanitized acceptance diagnostics workflow integration."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AcceptanceWorkflowContractTests(unittest.TestCase):
	def test_resolver_jobs_collect_and_upload_diagnostics(self):
		text = (ROOT / ".github" / "workflows" / "resolver-tests.yml").read_text(encoding="utf-8")
		for job in ("resolver-tests", "phase3-digital-twin", "v237-artifact-acceptance", "v2381-remount-image"):
			self.assertIn(f"--job {job}", text)
		self.assertGreaterEqual(text.count("collect_acceptance_diagnostics.py"), 4)
		self.assertGreaterEqual(text.count("if-no-files-found: error"), 4)

	def test_staging_collects_diagnostics_before_preserving_evidence_upload(self):
		text = (ROOT / ".github" / "workflows" / "staging-acceptance.yml").read_text(encoding="utf-8")
		collector = text.index("Collect sanitized staging diagnostics")
		upload = text.index("name: aud-r4-08-prod-staging-evidence", collector)
		self.assertIn("--job staging-acceptance", text[collector:upload])
		self.assertIn("staging-acceptance-diagnostics.json", text[collector:])
		self.assertIn("uses: actions/upload-artifact@", text[upload:])
		self.assertIn("security-evidence/aud-r4-08-prod-staging-evidence.json", text[upload:])
		self.assertIn("staging-acceptance-diagnostics.json", text[upload:])
		self.assertIn("if: always()", text[collector:upload])


if __name__ == "__main__":
	unittest.main()
