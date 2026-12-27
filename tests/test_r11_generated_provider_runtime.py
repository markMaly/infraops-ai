"""Round 11 generated-runtime provider transport contracts."""
from pathlib import Path
import ast
import unittest

ROOT = Path(__file__).resolve().parents[1]


class GeneratedProviderRuntimeTests(unittest.TestCase):
	def test_generator_embeds_canonical_transport_and_runtime_uses_embedded_symbols(self):
		generator235 = (ROOT / "upgrades" / "upgrade-infraops-v235.py").read_text(encoding="utf-8")
		generator238 = (ROOT / "upgrades" / "upgrade-infraops-v238.py").read_text(encoding="utf-8")
		runtime = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
		self.assertIn('"architecture/provider_transports"', generator235)
		self.assertIn('"architecture/provider_transports"', generator238)
		self.assertIn("globals().get('HttpProviderTransport')", runtime)
		self.assertNotIn("from resolver.architecture import HttpProviderTransport", runtime)

	def test_runtime_and_transport_parse(self):
		ast.parse((ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8"))
		ast.parse((ROOT / "resolver" / "architecture" / "provider_transports.py").read_text(encoding="utf-8"))

	def test_release_agent_with_provider_modules_compiles(self):
		from scripts.release_agent_artifact import generate_release_agent_v238

		artifact = generate_release_agent_v238()
		compile(artifact["agent"], "app.py", "exec", dont_inherit=True)
		self.assertIn(b"class HttpProviderTransport", artifact["agent"])
		self.assertIn(b"def resolve_provider_config", artifact["agent"])


if __name__ == "__main__":
	unittest.main()
