import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from scripts.device_write_helper import execute,systemd_state


class HostHelperHardeningTests(unittest.TestCase):
    def test_exact_systemd_identity(self):
        self.assertEqual(systemd_state("dns.service",lambda _: "InvocationID="+ "a"*32+"\nActiveState=active"),"active:"+"a"*32)

    def test_ambiguous_systemd_identity(self):
        for raw in ("ActiveState=active\nActiveState=inactive",
                    "ActiveState=active\nInvocationID=abc\nInvocationID=def",
                    "ActiveState=active\ninvalid"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                systemd_state("dns.service",lambda _:raw)

    def test_empty_invocation_denied(self):
        run=Mock()
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(ValueError):
                execute(Path(root)/"db",{"systemd":{"dns.service":["start"]}},
                        "systemd","dns.service","start",1,"a"*64,"inactive:",run=run)
        run.assert_not_called()

    def test_null_legacy_state_quarantines_host(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE host_writes(dispatch TEXT PRIMARY KEY,target TEXT,token INTEGER,action TEXT,expected TEXT,status TEXT)")
                db.execute("INSERT INTO host_writes VALUES (?,?,?,?,?,NULL)",
                           ("b"*64,"docker:other",1,"start","exited"))
            run=Mock()
            result=execute(path,{"systemd":{"dns.service":["start"]}},
                           "systemd","dns.service","start",2,"a"*64,"inactive:"+"c"*32,run=run)
            self.assertEqual(result,"blocked")
            run.assert_not_called()
