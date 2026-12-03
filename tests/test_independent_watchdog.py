import tempfile
import unittest
import sqlite3
from pathlib import Path
from unittest.mock import Mock
from resolver.independent_watchdog import watchdog_tick,watchdog_config

class WatchdogTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.cfg={"mode":"full","services":{"prometheus":"http://127.0.0.1:9090/-/ready"}}
        self.inspect=Mock(return_value=("a"*64,"exited",False))
        self.probe=Mock(return_value="down")
        self.start=Mock()
        self.now=1000
        self.stop=Mock(return_value=False)
    def tick(self):
        return watchdog_tick(self.db,self.cfg,self.inspect,self.probe,self.start,self.stop,lambda:self.now,lambda _:None)[0]["status"]
    def test_confirm_then_start_and_verify(self):
        self.assertEqual(self.tick(),"awaiting_confirmation")
        self.now+=60
        self.inspect.side_effect=[("a"*64,"exited",False),("a"*64,"exited",False),("a"*64,"running",True)]
        self.probe.side_effect=["down","down","healthy"]
        self.assertEqual(self.tick(),"verified")
        self.start.assert_called_once_with("a"*64)
    def test_observe_only_and_stop(self):
        self.cfg["mode"]="observe"
        self.assertEqual(self.tick(),"observe_only")
        self.cfg["mode"]="full"
        self.stop.return_value=True
        self.now+=60
        self.assertEqual(self.tick(),"observe_only")
        self.start.assert_not_called()
    def test_running_unhealthy_not_restarted(self):
        self.inspect.return_value=("a"*64,"running",True)
        self.assertEqual(self.tick(),"unverified_failure")
        self.start.assert_not_called()
    def test_uncertain_quarantine_after_cooldown(self):
        self.tick()
        self.now+=60
        self.start.side_effect=TimeoutError
        self.assertEqual(self.tick(),"uncertain")
        self.now+=4000
        self.tick()
        self.now+=60
        self.assertEqual(self.tick(),"quarantined_or_cooldown")
        self.start.assert_called_once()
    def test_unknown_probe_never_starts(self):
        self.probe.return_value="unknown"
        self.assertEqual(self.tick(),"unverified_failure")
        self.now+=60
        self.assertEqual(self.tick(),"unverified_failure")
        self.start.assert_not_called()
    def test_invalid_config(self):
        for url in ("http://example.org:9090/-/ready","http://127.0.0.1:9090/other","http://127.0.0.1/-/ready"):
            with self.assertRaises(ValueError):
                watchdog_config({"mode":"full","services":{"prometheus":url}})
