import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from staging import recovery_target as target
from staging.recovery_target_transport import RecoveryTargetTransport


class RecoveryTargetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        data = Path(self.tmp.name)
        self.prev = {
            "DATA": target.DATA,
            "STATE_FILE": target.STATE_FILE,
            "RESOURCE_ID": target.RESOURCE_ID,
        }
        target.DATA = data
        target.STATE_FILE = data / "state.json"
        target.RESOURCE_ID = "recovery-target:test"
        target.save_state(target._default_state())
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), target.Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def tearDown(self):
        target.DATA = self.prev["DATA"]
        target.STATE_FILE = self.prev["STATE_FILE"]
        target.RESOURCE_ID = self.prev["RESOURCE_ID"]

    def test_fail_heal_observe_and_replay_protection(self):
        base = f"http://127.0.0.1:{self.port}"
        transport = RecoveryTargetTransport(base_url=base)
        dispatch = "a" * 64
        self.assertTrue(transport.fail("b" * 64))
        before = transport.read()
        self.assertEqual(before["ActiveState"], "failed")
        self.assertTrue(transport.start(dispatch))
        after = transport.read()
        self.assertEqual(after["ActiveState"], "active")
        self.assertEqual(after["mutation_count"], 2)
        # Same dispatch cannot mutate again.
        self.assertFalse(transport.start(dispatch))
        with urlopen(base + "/history", timeout=2) as resp:
            history = json.loads(resp.read().decode())
        self.assertEqual(history["resource_id"], "recovery-target:test")
        self.assertGreaterEqual(len(history["history"]), 2)


if __name__ == "__main__":
    unittest.main()
