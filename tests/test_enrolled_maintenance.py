import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import resolver.enrolled_maintenance as mod
from resolver.maintenance_recovery import maintenance_recovery_enrollment,match_maintenance_recovery,maintenance_recovery_observe

class MaintenanceExecutorTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.config={"type":"ssh","maintenance_kind":"plex","maintenance_resource":"plex","maintenance_accepted":True,"management_independent":True}
        self.ssh=Mock(side_effect=[(0,"ready"),(0,"ready"),(0,"ready"),(0,"applied"),(0,"healthy")])
        for k,v in {"BASE":Path(tmp.name),"LOCK":threading.RLock(),"enrolled_devices":lambda:{"helper":self.config},"enrolled_ssh":self.ssh,"save":Mock(),"record":Mock(), "executor_dispatch_fence":lambda *args:True,"executor_stop_active":lambda:False}.items():
            p=patch.object(mod,k,v,create=True);p.start();self.addCleanup(p.stop)
        p=patch.dict("os.environ",{"INFRAOPS_EXECUTOR_MAINTENANCE":"1","INFRAOPS_EXECUTOR_MAINTENANCE_KINDS":"plex"});p.start();self.addCleanup(p.stop)
        self.q={"_ui":"full_auto_enrolled_maintenance","device":"helper","kind":"plex","resource":"plex","dispatch_id":"a"*64}
    def test_fixed_command_and_verification(self):
        self.assertEqual(mod.enrolled_maintenance_dispatch(self.q)["status"],"executed")
        self.ssh.assert_any_call(self.config,"sudo -n /usr/local/sbin/infraops-plex-recovery apply plex")
    def test_resource_mismatch_blocks_before_ssh(self):
        with self.assertRaises(ValueError):
            mod.enrolled_maintenance_dispatch(dict(self.q,resource="other"))
        self.ssh.assert_not_called()
    def test_unaccepted_helper(self):
        self.config["maintenance_accepted"]=False
        with self.assertRaises(ValueError):mod.enrolled_maintenance_dispatch(self.q)
        self.ssh.assert_not_called()
    def test_injected_command_rejected(self):
        with self.assertRaises(ValueError):mod.enrolled_maintenance_dispatch(dict(self.q,command="anything"))
        self.ssh.assert_not_called()
    def test_ambiguous_never_replayed(self):
        self.ssh.side_effect=[(0,"ready"),(0,"ready"),(0,"ready"),TimeoutError()]
        self.assertEqual(mod.enrolled_maintenance_dispatch(self.q)["status"],"manual_review")
        self.ssh.side_effect=None
        self.ssh.return_value=(0,"ready")
        self.assertEqual(mod.enrolled_maintenance_dispatch(dict(self.q,dispatch_id="b"*64))["status"],"blocked")

class MaintenanceAgentTests(unittest.TestCase):
    def test_exact_binding(self):
        e={"instance":"nas","kind":"plex","device":"helper","resource":"plex","probe":"independent","expected_enabled":True}
        b=maintenance_recovery_enrollment([e])
        labels={"alertname":"InfraOps NAS service unhealthy","instance":"nas","service":"plex"}
        self.assertEqual(match_maintenance_recovery(labels,b),e)
        self.assertIsNone(match_maintenance_recovery(dict(labels,service="other"),b))
    def test_storage_veto_and_freshness(self):
        target={"kind":"plex"}
        p={"status":"unhealthy","sample_time":99}
        self.assertEqual(maintenance_recovery_observe(target,{"status":"storage_warning"},p,90,100)["status"],"unknown")
        self.assertEqual(maintenance_recovery_observe(target,{"status":"service_recovery_review_candidate"},p,90,100)["status"],"repair_candidate")
        self.assertEqual(maintenance_recovery_observe(target,{"status":"service_recovery_review_candidate"},p,99,100)["status"],"unknown")
    def test_cert_requires_working_application(self):
        target={"kind":"certificate"}
        p={"status":"healthy","sample_time":99}
        self.assertEqual(maintenance_recovery_observe(target,{"status":"expiring"},p,90,100)["status"],"repair_candidate")
        self.assertEqual(maintenance_recovery_observe(target,{"status":"hostname_mismatch"},p,90,100)["status"],"unknown")
