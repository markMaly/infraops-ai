"""Runtime provider integration contracts for generated and package modes."""
from pathlib import Path
import ast
import unittest

ROOT = Path(__file__).resolve().parents[1]


class RuntimeProviderIntegrationTests(unittest.TestCase):
	def test_runtime_uses_one_resolved_configuration_path(self):
		source = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
		self.assertIn("_resolve_provider = runtime_ports.provider_config", source)
		self.assertIn("_resolve_provider('local', kind=os.environ.get('INFRAOPS_AI_LOCAL_PROVIDER')", source)
		self.assertIn("_resolve_provider('cloud', kind=os.environ.get('INFRAOPS_AI_CLOUD_PROVIDER')", source)
		self.assertIn("provider_kind=local_kind, endpoint=local_config.endpoint", source)
		self.assertIn("provider_kind=cloud_kind, endpoint=cloud_config.endpoint", source)
		self.assertIn("cloud_config.credential", source)
		self.assertNotIn("api_key=KEY", source)
		self.assertNotIn("globals().get('KEY')", source)
		self.assertNotIn("normalize_cloud_provider", source)
		self.assertNotIn("from resolver.architecture import HttpProviderTransport", source)

	def test_runtime_uses_injected_ports_and_parses(self):
		source = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
		self.assertIn('runtime_ports.provider_transport', source)
		self.assertNotIn("importlib.import_module('resolver.architecture.provider_transports')", source)
		ast.parse(source)


if __name__ == "__main__":
	unittest.main()
