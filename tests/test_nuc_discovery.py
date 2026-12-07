import importlib.util
import tempfile
import unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location("discovery",Path(__file__).resolve().parents[1]/"scripts/nuc_discovery.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class NucDiscoveryTests(unittest.TestCase):
    def test_projected_docker_metadata_only(self):
        calls=[]
        def run(argv):
            calls.append(argv)
            return "a"*64+"\nrunning\nunless-stopped\n"+'[{"Source":"/data","Destination":"/data","RW":true,"Secret":"hidden"}]'
        result=module.inspect_container("infraops-ai-agent",run)
        self.assertNotIn("Secret",str(result))
        self.assertIn("--format",calls[0])
        self.assertNotIn("Config.Env",str(calls))
    def test_files_are_metadata_only_and_symlinks_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"history.db").write_text("secret")
            (root/"fake.db").symlink_to(root/"history.db")
            result=module.candidate_files(root)
            self.assertEqual(len(result["files"]),1)
            self.assertNotIn("secret",str(result))
            self.assertFalse(result["complete"])
    def test_unavailable_is_not_health(self):
        def fail(_):
            raise TimeoutError
        self.assertEqual(module.inspect_container("grafana",fail)["status"],"unavailable")
        self.assertEqual(module.inspect_unit("docker.service",fail)["status"],"unavailable")
