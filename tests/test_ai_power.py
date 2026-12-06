import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from resolver.ai_power import (
    wol_packet, ai_power_begin, ai_power_finish, ai_power_activity,
    ai_power_snapshot, ai_power_claim_wake, ai_power_shutdown_if_idle,
    ai_power_reconcile, ai_power_ensure_ready,
)

class AIPowerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"

    def test_magic_packet_and_invalid_mac(self):
        self.assertEqual(wol_packet("02:11:22:33:44:55"),b"\xff"*6+bytes.fromhex("021122334455")*16)
        for mac in ("ff:ff:ff:ff:ff:ff","00:00:00:00:00:00","bad"):
            with self.assertRaises(ValueError):
                wol_packet(mac)

    def test_wake_deduplication(self):
        self.assertTrue(ai_power_claim_wake(self.db,1000))
        self.assertFalse(ai_power_claim_wake(self.db,1119))
        self.assertTrue(ai_power_claim_wake(self.db,1120))

    def test_uncertain_job_blocks_shutdown_after_restart(self):
        with patch.dict(os.environ,{"INFRAOPS_AI_POWER_ENABLED":"1"}):
            with self.assertRaises(TimeoutError):
                with ai_power_activity(self.db,"inference"):
                    raise TimeoutError
        self.assertEqual(ai_power_snapshot(self.db)["uncertain"],1)
        drain=Mock()
        self.assertEqual(ai_power_shutdown_if_idle(self.db,drain,Mock()),"busy")
        drain.assert_not_called()

    def test_shutdown_fences_admission(self):
        job=ai_power_begin(self.db,"training")
        self.assertEqual(ai_power_shutdown_if_idle(self.db,Mock(),Mock()),"busy")
        ai_power_finish(self.db,job,True)
        def drain():
            with self.assertRaises(RuntimeError):
                ai_power_begin(self.db,"inference")
            return "a"*64
        self.assertEqual(ai_power_shutdown_if_idle(self.db,drain,lambda fence:fence=="a"*64,now=time.time()+3600),"shutdown_requested")
        with self.assertRaises(RuntimeError):
            ai_power_begin(self.db,"benchmark")
        with sqlite3.connect(self.db) as db:
            state,stamp=db.execute("SELECT state,updated FROM ai_power_gate").fetchone()
        self.assertEqual(ai_power_reconcile(self.db,state,stamp,lambda:False),"blocked")
        self.assertEqual(ai_power_reconcile(self.db,state,stamp,lambda:True),"reconciled")
        self.assertIsInstance(ai_power_begin(self.db,"inference"),str)

    def test_wake_only_after_unavailable_probe(self):
        wake=Mock()
        probe=Mock(side_effect=[{"status":"unavailable"},{"status":"model_available"}])
        with patch.dict(os.environ,{"INFRAOPS_AI_POWER_ENABLED":"1","INFRAOPS_AI_WOL_MAC":"02:11:22:33:44:55","INFRAOPS_AI_WOL_BROADCAST":"192.168.7.255","INFRAOPS_AI_WOL_NETWORK":"192.168.7.0/24"}):
            ai_power_ensure_ready(self.db,"http://ai/v1","model",probe=probe,sleep=lambda _:None,wake=wake)
        wake.assert_called_once()
