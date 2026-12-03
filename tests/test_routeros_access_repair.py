import tempfile
import threading
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import resolver.routeros_access_repair as mod

class AccessRepairTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config={"automatic_access_ports":{"ether5":{"role":"access","expected_enabled":True,"management_independent":True,"independent_health_enrolled":True}},"protected_interfaces":["ether1"]}
        self.before={"status":"observed","device":"switch","interface":"ether5","object_id":"*A","disabled":True,"running":False}
        self.after=dict(self.before,disabled=False,running=True)
        self.read=Mock(side_effect=[self.before,self.before,self.after])
        self.write=Mock(return_value={"exit_code":0,"timed_out":False})
        for key,value in {"BASE":Path(tmp.name),"LOCK":threading.RLock(),"routeros_cli_config":lambda *a,**k:self.config,"routeros_cli_identity":lambda c:{"identity":"switch"},"routeros_link_dispatch":self.read,"routeros_cli_run":self.write,"save":Mock(),"record":Mock(),"executor_stop_active":lambda:False}.items():
            p=patch.object(mod,key,value,create=True);p.start();self.addCleanup(p.stop)
        p=patch.dict("os.environ",{"INFRAOPS_EXECUTOR_ACCESS_REPAIR":"1"});p.start();self.addCleanup(p.stop)
        self.q={"_ui":"full_auto_access_enable","device":"switch","interface":"ether5","dispatch_id":"a"*64}
    def test_fixed_enable_and_verification(self):
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"executed")
        self.assertIn("disabled=no",self.write.call_args.args[1])
        self.assertIn("object changed",self.write.call_args.args[1])
    def test_protected_never_written(self):
        self.config["protected_interfaces"].append("ether5")
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"blocked")
        self.write.assert_not_called()
    def test_physical_failure_not_configuration_repair(self):
        self.read.side_effect=None
        self.read.return_value=dict(self.before,disabled=False)
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"blocked")
        self.write.assert_not_called()
    def test_unknown_write_quarantines(self):
        self.write.side_effect=TimeoutError
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"manual_review")
        with sqlite3.connect(mod.BASE/"automatic-access.sqlite") as db:
            db.execute("UPDATE access_claims SET created=0")
        self.read.side_effect=None
        self.read.return_value=self.before
        self.assertEqual(mod.routeros_access_repair_dispatch(dict(self.q,dispatch_id="b"*64))["status"],"blocked")
        self.write.assert_called_once()
    def test_injection_and_unapproved_role(self):
        for args in [("bad;reboot","ether5","*A"),("switch",'ether5"',"*A"),("switch","ether5","*A;reboot")]:
            with self.assertRaises(ValueError):
                mod.access_enable_command(*args)
        self.config["automatic_access_ports"]["ether5"]["role"]="wan"
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"blocked")
        self.write.assert_not_called()
