import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import resolver.full_auto_service as mod

class FullAutoServiceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from cryptography.fernet import Fernet
        key=Path(tmp.name)/'rollback.key'
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)
        self.config={"type":"ssh","allow_auto_start":True,"independent_health_enrolled":True,"management_independent":True}
        self.before={"ActiveState":"failed","InvocationID":"old"}
        self.active={"ActiveState":"active","InvocationID":"new"}
        self.state=Mock(side_effect=[self.before,self.before,self.before,self.active])
        self.ssh=Mock(return_value=(0,""))
        self.saved=Mock()
        self.stop=Mock(return_value=False)
        for key,value in {"BASE":Path(tmp.name),"LOCK":threading.RLock(),"enrolled_devices":lambda:{"dns1":self.config},"enrolled_unit":lambda c:"dns.service","enrolled_service_state":self.state,"enrolled_ssh":self.ssh,"save":self.saved,"record":Mock(), "executor_dispatch_fence":lambda *args:True,"executor_stop_active":self.stop}.items():
            p=patch.object(mod,key,value,create=True);p.start();self.addCleanup(p.stop)
        p=patch.dict("os.environ",{"INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE":"1"});p.start();self.addCleanup(p.stop)
        self.q={"_ui":"full_auto_service_start","device":"dns1","dispatch_id":"a"*64,"expected_unit":"dns.service"}
    def test_start_stopped_only_and_no_replay(self):
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"executed")
        self.ssh.assert_called_once_with(self.config,"sudo -n /usr/bin/systemctl start dns.service")
        self.state.side_effect=None
        self.state.return_value=self.before
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"blocked")
        self.ssh.assert_called_once()
    def test_permission_and_stop(self):
        self.config["allow_auto_start"]=False
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"blocked")
        self.config["allow_auto_start"]=True
        self.stop.return_value=True
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"blocked")
        self.ssh.assert_not_called()
    def test_running_service_never_restarted(self):
        self.state.side_effect=None
        self.state.return_value=self.active
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"blocked")
        self.ssh.assert_not_called()
    def test_timeout_not_replayed(self):
        self.ssh.side_effect=TimeoutError
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"manual_review")
        self.state.side_effect=None
        self.state.return_value=self.before
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"blocked")
        self.ssh.assert_called_once()

    def test_ambiguous_transaction_blocks_new_dispatch_after_cooldown(self):
        import sqlite3
        self.ssh.side_effect=TimeoutError
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"manual_review")
        with sqlite3.connect(mod.BASE/"automatic-service.sqlite") as db:
            db.execute("UPDATE auto_service_claims SET created=0")
        self.state.side_effect=None
        self.state.return_value=self.before
        self.assertEqual(mod.full_auto_service_dispatch(dict(self.q,dispatch_id="b"*64))["status"],"blocked")
        self.ssh.assert_called_once()

    def test_state_change_after_executing_audit_blocks_ssh(self):
        self.state.side_effect=[self.before,self.before,self.active]
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"manual_review")
        self.ssh.assert_not_called()

    def test_stop_after_executing_audit_blocks_ssh(self):
        def save(entry):
            if entry["status"]=="executing":
                self.stop.return_value=True
        self.saved.side_effect=save
        self.assertEqual(mod.full_auto_service_dispatch(self.q)["status"],"manual_review")
        self.ssh.assert_not_called()


    def test_wrong_expected_unit_blocks_before_observation(self):
        self.assertEqual(mod.full_auto_service_dispatch(dict(self.q,expected_unit="other.service"))["status"],"blocked")
        self.state.assert_not_called()
        self.ssh.assert_not_called()
