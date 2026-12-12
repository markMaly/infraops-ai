import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.executor_guard import distributed_coordination_quarantine,executor_rpc_stop_admitted
from resolver.distributed_incidents import cross_site_coordination_claim,cross_site_coordination_finish

class DistributedExecutorGateTests(unittest.TestCase):
    def test_claim_and_uncertain_state_remain_quarantined(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"db"
            with sqlite3.connect(path) as db:
                self.assertFalse(distributed_coordination_quarantine(db))
            token=cross_site_coordination_claim(path,"shared-dns","incident",1,now=100)
            with sqlite3.connect(path) as db:
                self.assertTrue(distributed_coordination_quarantine(db))
            self.assertTrue(cross_site_coordination_finish(path,"shared-dns","incident",1,token,now=200))
            with sqlite3.connect(path) as db:
                self.assertTrue(distributed_coordination_quarantine(db))
    def test_rpc_quarantine_overrides_otherwise_permitted_write(self):
        with patch("resolver.executor_guard.unified_executor_stop_active",return_value=False),patch("resolver.executor_guard.executor_distributed_quarantine_active",return_value=True):
            for op in ("full_auto_service_start","forward_recovery_step","multi_repair","full_auto_poe_cycle","decision"):
                self.assertFalse(executor_rpc_stop_admitted(op))
            self.assertTrue(executor_rpc_stop_admitted("ssh_host_status"))
