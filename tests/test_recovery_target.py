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
            "DB_FILE": target.DB_FILE,
            "RESOURCE_ID": target.RESOURCE_ID,
            "STORAGE": dict(target.STORAGE),
        }
        target.DATA = data
        target.DB_FILE = data / "target.sqlite"
        target.RESOURCE_ID = "recovery-target:test"
        target.STORAGE = {"ok": False, "reason": "uninitialized"}
        target.init_storage()
        self.assertTrue(target.STORAGE.get("ok"))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), target.Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def tearDown(self):
        target.DATA = self.prev["DATA"]
        target.DB_FILE = self.prev["DB_FILE"]
        target.RESOURCE_ID = self.prev["RESOURCE_ID"]
        target.STORAGE = self.prev["STORAGE"]

    def test_fail_heal_observe_and_replay_protection(self):
        base = f"http://127.0.0.1:{self.port}"
        transport = RecoveryTargetTransport(
            base_url=base, enrolled_resource_id="recovery-target:test"
        )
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

    def test_permanent_replay_survives_display_prune_and_restart(self):
        """PR6-AUD-005: ledger outlives pruned display history and process restart."""
        first = "c" * 64
        self.assertEqual(target.mutate(action="fail", dispatch=first)["status"], "applied")
        # More than 50 subsequent distinct operations.
        for i in range(51):
            d = f"{i:064x}"
            action = "heal" if i % 2 == 0 else "fail"
            result = target.mutate(action=action, dispatch=d)
            self.assertEqual(result["status"], "applied", msg=result)
        # Restart storage without wiping ledger.
        target.STORAGE = {"ok": False, "reason": "uninitialized"}
        target.init_storage()
        self.assertTrue(target.STORAGE.get("ok"))
        before = target.observe()["mutation_count"]
        replay = target.mutate(action="heal", dispatch=first)
        self.assertEqual(replay["status"], "replay_blocked")
        self.assertEqual(replay["writes"], 0)
        self.assertEqual(target.observe()["mutation_count"], before)

    def test_identity_mismatch_fail_closed(self):
        """PR6-AUD-006: never reset history on identity mismatch."""
        target.RESOURCE_ID = "recovery-target:other"
        target.STORAGE = {"ok": False, "reason": "uninitialized"}
        target.init_storage()
        self.assertFalse(target.STORAGE.get("ok"))
        self.assertEqual(target.STORAGE.get("reason"), "identity_mismatch")
        blocked = target.mutate(action="fail", dispatch="d" * 64)
        self.assertEqual(blocked["status"], "storage_blocked")
        self.assertEqual(blocked["writes"], 0)

    def test_missing_dispatch_ledger_not_recreated(self):
        """PR7-AUD-004: dropped ledger fails closed; identity retained."""
        import sqlite3

        with sqlite3.connect(target.DB_FILE) as db:
            db.execute("DROP TABLE dispatch_ledger")
        target.STORAGE = {"ok": False, "reason": "uninitialized"}
        target.init_storage()
        self.assertFalse(target.STORAGE.get("ok"))
        self.assertEqual(target.STORAGE.get("reason"), "missing_safety_tables")
        self.assertIn("dispatch_ledger", target.STORAGE.get("missing") or [])
        blocked = target.mutate(action="fail", dispatch="e" * 64)
        self.assertEqual(blocked["writes"], 0)
        ready = target.readiness()
        self.assertFalse(ready.get("ready_for_recovery"))

    def test_noop_dispatch_persisted_and_blocks_later_mutation(self):
        """PR7-AUD-006: already_healthy dispatch cannot mutate after later failure."""
        first = "f" * 64
        self.assertEqual(target.mutate(action="start", dispatch=first)["status"], "already_healthy")
        self.assertEqual(target.mutate(action="fail", dispatch="1" * 64)["status"], "applied")
        replay = target.mutate(action="heal", dispatch=first)
        self.assertEqual(replay["status"], "replay_blocked")
        self.assertEqual(replay["writes"], 0)


if __name__ == "__main__":
    unittest.main()
