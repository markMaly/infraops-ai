import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("stage_watchdog",ROOT/"scripts/stage-watchdog.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class WatchdogStagingTests(unittest.TestCase):
    def test_isolated_bundle_and_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"bundle"
            hashes=module.stage_watchdog(target)
            self.assertEqual(hashes,json.loads((target/"SHA256SUMS.json").read_text()))
            self.assertIn("resolver/distributed_stop.py",hashes)
            self.assertIn("resolver/independent_watchdog.py",hashes)
            for name,digest in hashes.items():
                p=target/name
                self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),digest)
                self.assertEqual(p.stat().st_mode&0o777,0o600)
            unit=(target/"infraops-independent-watchdog.service").read_text()
            self.assertIn("python3 -I -B",unit)
            self.assertIn("resolver.independent_watchdog",unit)
            with self.assertRaises(FileExistsError):
                module.stage_watchdog(target)
