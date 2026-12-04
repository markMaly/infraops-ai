import hashlib
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver import bound_service_approval as mod

class BoundApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.db=self.base/"agent.db"
        self.dispatch=hashlib.sha256(b"incident:service:1").hexdigest()
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE recovery_reservations(target TEXT,incident TEXT,generation INTEGER,dispatch TEXT,state TEXT)")
            db.execute("INSERT INTO recovery_reservations VALUES ('service:dns1','incident',1,?,'claimed')",(self.dispatch,))
            db.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,operation TEXT,phase TEXT,grafana TEXT,attempts INTEGER)")
            db.execute("INSERT INTO resolver_cases VALUES ('incident',1,NULL,'dispatching','firing',1)")
        self.db.chmod(0o600)
        env=patch.dict(os.environ,{"INFRAOPS_AGENT_STOP_DATABASE":str(self.db),"INFRAOPS_AGENT_DATABASE_UID":str(os.geteuid())})
        env.start()
        self.addCleanup(env.stop)
        self.entries={}
        self.config={"type":"ssh","unit":"dns.service","allow_restart":True}
        self.before={"ActiveState":"failed","InvocationID":"old"}
        self.state=Mock(return_value=self.before)
        self.ssh=Mock(return_value=(0,""))
        self.stop=Mock(return_value=False)
        self.store=Mock()
        self.store.save.side_effect=lambda dispatch,snapshot:setattr(self,"snapshot",snapshot)
        self.store.load.side_effect=lambda *args:self.snapshot
        p=patch.multiple(mod,create=True,BASE=self.base,LOCK=threading.RLock(),entries=self.entries,executor_stop_active=self.stop,enrolled_devices=lambda:{"dns1":self.config.copy()},enrolled_unit=lambda c:c["unit"],enrolled_service_state=self.state,enrolled_ssh=self.ssh,save=lambda e:self.entries.update({e["id"]:e.copy()}),record=Mock(),production_snapshot_store=lambda base:self.store)
        p.start()
        self.addCleanup(p.stop)
        self.q={"_ui":"propose_bound_ssh_service_restart","device":"dns1","expected_unit":"dns.service","dispatch_id":self.dispatch}
    def pending(self):
        self.assertEqual(mod.bound_service_propose(self.q),{"id":self.dispatch,"status":"pending"})
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_cases SET operation=?,phase='awaiting_approval'",(self.dispatch,))
        return self.entries[self.dispatch]
    def test_proposal_never_writes_and_wrong_unit_blocks(self):
        self.assertEqual(mod.bound_service_propose(dict(self.q,expected_unit="other.service")),{"status":"blocked"})
        self.pending()
        self.ssh.assert_not_called()
        self.assertEqual(mod.bound_service_propose(self.q),{"status":"blocked"})
    def test_manual_only_and_live_generation(self):
        entry=self.pending()
        with self.assertRaises(ValueError):
            mod.bound_service_decide(entry,"approve","automatic")
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_cases SET generation=2")
        self.assertEqual(mod.bound_service_decide(entry,"approve","manual")["status"],"blocked")
        self.ssh.assert_not_called()
    def test_expired_stop_and_reject(self):
        entry=self.pending()
        self.assertEqual(mod.bound_service_decide(dict(entry,created=time.time()-601),"approve","manual")["status"],"blocked")
        self.stop.return_value=True
        self.assertEqual(mod.bound_service_decide(dict(entry),"approve","manual")["status"],"blocked")
        self.assertEqual(mod.bound_service_decide(dict(entry),"reject","manual")["status"],"rejected")
        self.ssh.assert_not_called()
    def test_approval_persists_process_verification(self):
        entry=self.pending()
        self.state.side_effect=[self.before,self.before,{"ActiveState":"active","InvocationID":"new"}]
        result=mod.bound_service_decide(entry,"approve","manual")
        self.assertEqual(result["status"],"executed")
        self.ssh.assert_called_once_with(self.config,"sudo -n /usr/bin/systemctl restart dns.service")
        with sqlite3.connect(self.base/"automatic-service.sqlite") as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions WHERE dispatch_id=?",(self.dispatch,)).fetchone(),("process_verified",))
