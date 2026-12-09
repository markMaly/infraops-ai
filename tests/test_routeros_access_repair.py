import tempfile
import threading
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import resolver.routeros_access_repair as mod
original_acceptance=mod.access_write_accepted

class AccessRepairTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from cryptography.fernet import Fernet
        key=Path(tmp.name)/'rollback.key'
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)
        self.config={"automatic_access_ports":{"ether5":{"role":"access","expected_enabled":True,"management_independent":True,"independent_health_enrolled":True}},"protected_interfaces":["ether1"]}
        self.before={"status":"observed","device":"switch","interface":"ether5","object_id":"*A","disabled":True,"running":False}
        self.after=dict(self.before,disabled=False,running=True)
        self.read=Mock(side_effect=[self.before,self.before,self.before,self.after])
        self.write=Mock(return_value={"exit_code":0,"timed_out":False})
        self.acceptance=Mock(return_value=True)
        p=patch.object(mod,"access_write_accepted",self.acceptance);p.start();self.addCleanup(p.stop)
        for key,value in {"BASE":Path(tmp.name),"LOCK":threading.RLock(),"routeros_cli_config":lambda *a,**k:self.config,"routeros_cli_identity":lambda c:{"identity":"switch"},"routeros_link_dispatch":self.read,"routeros_cli_run":self.write,"save":Mock(),"record":Mock(), "executor_dispatch_fence":lambda *args:True,"executor_stop_active":lambda:False}.items():
            p=patch.object(mod,key,value,create=True);p.start();self.addCleanup(p.stop)
        p=patch.dict("os.environ",{"INFRAOPS_EXECUTOR_ACCESS_REPAIR":"1"});p.start();self.addCleanup(p.stop)
        # Authority is ledger-backed; unit tests inject transport only and mock the gate.
        p=patch("resolver.recovery_authority.authorize_transport_write",return_value={"allowed":True,"reason":"ok"});p.start();self.addCleanup(p.stop)
        p=patch("resolver.executor_guard.unified_executor_stop_active",return_value=False);p.start();self.addCleanup(p.stop)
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


    def test_missing_or_revoked_acceptance_blocks_write(self):
        self.acceptance.return_value=False
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"blocked")
        self.write.assert_not_called()
        self.read.side_effect=[self.before,self.before,self.before,self.after]
        self.acceptance.side_effect=[True,False]
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"manual_review")
        self.write.assert_not_called()

    def test_changed_state_at_final_preflight(self):
        self.read.side_effect=[self.before,self.before,dict(self.before,object_id="*B")]
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"manual_review")
        self.write.assert_not_called()

    def test_exact_contract_and_expiry(self):
        import json
        import os
        from types import SimpleNamespace
        from unittest.mock import patch
        contract=mod.access_write_contract("switch","switch","ether5",self.config,self.before)
        self.assertNotEqual(contract,mod.access_write_contract("switch","switch","ether5",self.config,dict(self.before,object_id="*B")))
        p=mod.BASE/"acceptance.json"
        record={"contract_sha256":contract,"accepted_at":100,"expires_at":900,"isolated_test_passed":True,"exclusive_change_window":True}
        p.write_text(json.dumps(record))
        p.chmod(0o600)
        real=os.fstat
        def owned(fd):
            st=real(fd)
            return SimpleNamespace(st_mode=st.st_mode,st_uid=0)
        with patch("os.fstat",side_effect=owned):
            self.assertTrue(original_acceptance(contract,p,200))
            self.assertFalse(original_acceptance(contract,p,900))
            self.assertFalse(original_acceptance("0"*64,p,200))
            p.write_text(json.dumps(dict(record,expires_at=1001)))
            self.assertFalse(original_acceptance(contract,p,200))
            p.chmod(0o644)
            self.assertFalse(original_acceptance(contract,p,200))


    def fenced_config(self):
        self.config["device_fencing"]="routeros-exclusive-v1"
        p=patch.object(mod,"production_dispatch_token",return_value=42)
        p.start()
        self.addCleanup(p.stop)
        claim={"status":"claimed","dispatch":self.q["dispatch_id"],"executor_id":"test-exec"}
        p=patch.object(mod,"_claim_before_production_write",return_value=claim)
        p.start()
        self.addCleanup(p.stop)
        p=patch.object(mod,"_finalize_production_write",return_value={"status":"ok"})
        p.start()
        self.addCleanup(p.stop)
        receipt=mod.BASE/"receipt.txt"
        receipt.write_text("infraops-applied:"+self.q["dispatch_id"]+"\n")
        receipt.chmod(0o600)
        self.write.return_value={"exit_code":0,"timed_out":False,"output":{"stdout":{"path":str(receipt)}}}
        return receipt

    def test_fenced_access_dispatch_and_durable_command_order(self):
        self.fenced_config()
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"executed")
        command=self.write.call_args.args[1]
        claim=command.index('comment="applying:42:')
        write=command.index('/interface ethernet set $p disabled=no')
        completed=command.index('comment="done:42"')
        self.assertLess(command.index("stale fence"),claim)
        self.assertLess(claim,write)
        self.assertLess(write,completed)
        self.assertIn("fence quarantined",command)
        self.assertIn("infraops-fence-ether5",command)
        self.assertIn("infraops-applied:"+self.q["dispatch_id"],command)

    def test_fenced_missing_execution_claim_never_writes(self):
        self.fenced_config()
        with patch.object(
            mod,
            "_claim_before_production_write",
            return_value={"status":"rejected","reason":"missing_reservation","writes":0},
        ):
            # apply() False maps to repair_transaction uncertain → manual_review.
            self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"manual_review")
        self.write.assert_not_called()

    def test_fenced_wrong_receipt_quarantines(self):
        receipt=self.fenced_config()
        receipt.write_text("infraops-applied:"+"b"*64)
        self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"manual_review")
        with sqlite3.connect(mod.BASE/"automatic-access.sqlite") as db:
            db.execute("UPDATE access_claims SET created=0")
        self.read.side_effect=None
        self.read.return_value=self.before
        self.assertEqual(mod.routeros_access_repair_dispatch(dict(self.q,dispatch_id="b"*64))["status"],"blocked")
        self.write.assert_called_once()

    def test_required_fencing_has_no_legacy_fallback(self):
        with patch.dict("os.environ",{"INFRAOPS_REQUIRE_DEVICE_FENCING":"1"}):
            self.assertEqual(mod.routeros_access_repair_dispatch(self.q)["status"],"blocked")
        self.write.assert_not_called()

    def test_invalid_fence_tokens_rejected(self):
        for token in (0,-1,True,2**63,"42"):
            with self.assertRaises(ValueError):
                mod.access_fenced_command("switch","ether5","*A",token,"a"*64)
        with self.assertRaises(ValueError):
            mod.access_fenced_command("switch","ether5","*A",42,"bad;command")
