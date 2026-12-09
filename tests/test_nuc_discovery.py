import importlib.util
import json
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

    def test_host_inventory_schema_and_no_secret_leak(self):
        def run(argv):
            if argv[:2] == ["/bin/df", "-B1"]:
                return "Size Avail Mounted\n1000 500 /\n"
            if argv[:3] == ["/usr/bin/git", "-C", "/opt/infraops-auto"]:
                if "rev-parse" in argv:
                    return "a" * 40 + "\n"
                return "\n"
            raise TimeoutError(argv)
        payload = module.host_inventory(run=run)
        self.assertIn("os_release", payload)
        self.assertIn("architecture", payload)
        self.assertIn("python_version", payload)
        self.assertIn("mem_total_kb", payload)
        self.assertIn("emergency_stop", payload)
        self.assertIn("pending_marker", payload)
        self.assertNotRegex(json.dumps(payload), r"(?i)(password|api[_-]?key|token=)")
