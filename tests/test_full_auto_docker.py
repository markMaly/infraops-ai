import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import resolver.full_auto_docker as mod
from resolver.docker_recovery import docker_recovery_enrollment,match_docker_recovery

class DockerRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from cryptography.fernet import Fernet
        key=Path(tmp.name)/'rollback.key'
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)
        self.before={"service":"loki","id":"a"*64,"running":False,"status":"exited"}
        self.active=dict(self.before,running=True,status="running")
        # Extra reads cover preflight + post-start apply confirmation + verify.
        self.read=Mock(side_effect=[self.before,self.before,self.before,self.active,self.active,self.active])
        self.start=Mock()
        for key,value in {"BASE":Path(tmp.name),"LOCK":threading.RLock(),"monitoring_container":self.read,"docker_alloy":self.start,"save":Mock(),"record":Mock(), "executor_dispatch_fence":lambda *args:True,"executor_stop_active":lambda:False}.items():
            p=patch.object(mod,key,value,create=True);p.start();self.addCleanup(p.stop)
        p=patch.dict("os.environ",{"INFRAOPS_EXECUTOR_FULL_AUTO_DOCKER":"1","INFRAOPS_EXECUTOR_DOCKER_SERVICES":"loki","INFRAOPS_REQUIRE_DEVICE_FENCING":"0"});p.start();self.addCleanup(p.stop)
        self.q={"_ui":"full_auto_docker_start","service":"loki","dispatch_id":"b"*64,"expected_id":"a"*64}
    def test_fixed_start(self):
        self.assertEqual(mod.full_auto_docker_dispatch(self.q)["status"],"executed")
        self.start.assert_called_once_with("start","a"*64)
    def test_replaced_container_blocked_before_write(self):
        self.read.side_effect=None
        self.read.return_value=dict(self.before,id="c"*64)
        self.assertEqual(mod.full_auto_docker_dispatch(self.q)["status"],"blocked")
        self.start.assert_not_called()
    def test_missing_expected_identity_rejected(self):
        with self.assertRaises(ValueError):
            mod.full_auto_docker_dispatch({k:v for k,v in self.q.items() if k!="expected_id"})
        self.start.assert_not_called()
    def test_cloudflared_requires_separate_opt_in(self):
        with patch.dict("os.environ",{"INFRAOPS_EXECUTOR_DOCKER_SERVICES":"cloudflared","INFRAOPS_EXECUTOR_CLOUDFLARED_START":"0"}):
            self.assertEqual(mod.full_auto_docker_dispatch(dict(self.q,service="cloudflared"))["status"],"blocked")
        self.start.assert_not_called()
    def test_running_never_restarted(self):
        self.read.side_effect=None
        self.read.return_value=self.active
        self.assertEqual(mod.full_auto_docker_dispatch(self.q)["status"],"blocked")
        self.start.assert_not_called()
    def test_timeout_blocks_new_dispatch(self):
        import sqlite3
        self.start.side_effect=TimeoutError
        self.assertEqual(mod.full_auto_docker_dispatch(self.q)["status"],"manual_review")
        with sqlite3.connect(mod.BASE/"automatic-docker.sqlite") as db:
            db.execute("UPDATE docker_claims SET created=0")
        self.read.side_effect=None
        self.read.return_value=self.before
        self.assertEqual(mod.full_auto_docker_dispatch(dict(self.q,dispatch_id="c"*64))["status"],"blocked")
        self.start.assert_called_once()
    def test_enrollment_and_monitoring_dependency(self):
        e={"instance":"loki","service":"loki","probe":"loki-health"}
        self.assertEqual(match_docker_recovery({"instance":"loki","service":"loki","alertname":"InfraOps monitoring container stopped","infraops_action":"recover_container"},docker_recovery_enrollment([e])),e)
        with self.assertRaises(ValueError):
            docker_recovery_enrollment([dict(e,service="prometheus")])
        with self.assertRaises(ValueError):
            mod.full_auto_docker_dispatch(dict(self.q,service="prometheus"))


    def test_stop_after_audit_prevents_docker_start(self):
        stopped=[False]
        def audit(entry):
            if entry["status"]=="executing":
                stopped[0]=True
        with patch.object(mod,"executor_stop_active",side_effect=lambda:stopped[0]),patch.object(mod,"record",side_effect=audit):
            self.assertEqual(mod.full_auto_docker_dispatch(self.q)["status"],"manual_review")
        self.start.assert_not_called()
