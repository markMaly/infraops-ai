import tempfile
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock
from cryptography.fernet import Fernet
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from resolver.rollback_engine import capture_rollback
from resolver.transaction_recovery import reconcile_transaction,reconciliation_history

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.store=RollbackSnapshotStore(self.db,Fernet.generate_key())
        self.store.save("id",capture_rollback("device","v1",lambda:{"enabled":False},{"enabled":True}))
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
            db.execute("INSERT INTO repair_transactions VALUES ('id','applying',10)")
    def test_state_classification_never_replays(self):
        for state,expected in [({"enabled":False},"original_state_observed"),({"enabled":True},"desired_state_observed"),({"enabled":True,"other":1},"conflicting_state_observed")]:
            result=reconcile_transaction(self.db,self.store,"id","device","v1",lambda:state,lambda:True)
            self.assertEqual(result["status"],expected)
            self.assertFalse(result["automatic_replay"])
        self.assertEqual(len(reconciliation_history(self.db,"id")),3)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"applying")
    def test_not_quiescent_no_read(self):
        read=Mock()
        self.assertEqual(reconcile_transaction(self.db,self.store,"id","device","v1",read,lambda:False)["status"],"executor_not_quiescent")
        read.assert_not_called()
    def test_wrong_identity_or_unavailable_state(self):
        self.assertEqual(reconcile_transaction(self.db,self.store,"id","wrong","v1",Mock(),lambda:True)["status"],"evidence_unavailable")
    def test_transaction_changes_during_read(self):
        def read():
            with sqlite3.connect(self.db) as db:
                db.execute("UPDATE repair_transactions SET state='verified'")
            return {"enabled":True}
        self.assertEqual(reconcile_transaction(self.db,self.store,"id","device","v1",read,lambda:True)["status"],"transaction_changed")
        self.assertEqual(reconciliation_history(self.db,"id"),[])

    def test_production_inventory_reports_orphan_and_ambiguous_claims(self):
        from resolver.transaction_recovery import production_reconciliation_inventory
        ledger=self.db.parent/"automatic-service.sqlite"
        ledger.touch(mode=0o600)
        with sqlite3.connect(ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.executemany("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',10)",[("orphan",),("ambiguous",),("done",)])
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT,updated REAL)")
            db.executemany("INSERT INTO repair_transactions VALUES (?,?,20)",[("ambiguous","uncertain"),("done","verified")])
        rows=production_reconciliation_inventory(self.db.parent)
        self.assertEqual({r["dispatch_id"]:r["state"] for r in rows},{"orphan":"claim_without_transaction","ambiguous":"uncertain","done":"verified"})
        self.assertTrue(all(r["automatic_replay"] is False for r in rows))
        with sqlite3.connect(ledger) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0],3)
    def test_production_inventory_rejects_symlink(self):
        from resolver.transaction_recovery import production_reconciliation_inventory
        (self.db.parent/"automatic-docker.sqlite").symlink_to(self.db)
        self.assertEqual(production_reconciliation_inventory(self.db.parent),[{"ledger":"docker","status":"untrusted","automatic_replay":False}])

    def test_operator_close_requires_stop_and_exact_state(self):
        from resolver.transaction_recovery import operator_close_transaction,production_reconciliation_inventory
        ledger=self.db.parent/"automatic-service.sqlite"
        ledger.touch(mode=0o600)
        dispatch="a"*64
        with sqlite3.connect(ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.execute("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',10)",(dispatch,))
        def close(state="claim_without_transaction",stamp=10,stop=True,idle=True):
            return operator_close_transaction(self.db.parent,"service",dispatch,state,stamp,"admin","INFRA-123",lambda:idle,lambda:stop)
        self.assertEqual(close(stop=False),"blocked")
        self.assertEqual(close(idle=False),"blocked")
        self.assertEqual(close(stamp=11),"transaction_changed")
        self.assertEqual(close(),"operator_closed")
        self.assertEqual(close(),"transaction_changed")
        with sqlite3.connect(ledger) as db:
            self.assertEqual(db.execute("SELECT state FROM repair_transactions").fetchone()[0],"operator_closed")
            self.assertEqual(db.execute("SELECT operator,evidence FROM operator_reconciliation").fetchone(),("admin","INFRA-123"))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0],1)
        self.assertEqual(production_reconciliation_inventory(self.db.parent)[0]["state"],"operator_closed")


class CoordinatedReleaseTests(unittest.TestCase):
    def setUp(self):
        from resolver.recovery_orchestration import recovery_reservation_schema
        from resolver.transaction_recovery import operator_close_transaction
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.ledger=self.base/"automatic-service.sqlite"
        self.agent=self.base/"agent.sqlite"
        self.dispatch="a"*64
        self.target="service:dns1"
        for path in (self.ledger,self.agent):
            path.touch(mode=0o600)
        with sqlite3.connect(self.ledger) as db:
            db.execute("CREATE TABLE auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            db.execute("INSERT INTO auto_service_claims VALUES (?,'dns1','dns.service',10)",(self.dispatch,))
        with sqlite3.connect(self.agent) as db:
            recovery_reservation_schema(db)
            db.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT,grafana TEXT)")
            db.execute("INSERT INTO resolver_cases VALUES ('incident',1,'escalated','firing')")
            db.execute("INSERT INTO recovery_reservations VALUES (?,'incident',1,?,10,'quarantined')",(self.target,self.dispatch))
            db.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,'incident',1,?,'claimed',10)",(self.target,self.dispatch))
        self.assertEqual(operator_close_transaction(self.base,"service",self.dispatch,"claim_without_transaction",10,"admin","INFRA-123",lambda:True,lambda:True),"operator_closed")
    def release(self,**kwargs):
        from resolver.transaction_recovery import operator_release_quarantine
        params=dict(base=self.base,agent_database=self.agent,kind="service",dispatch=self.dispatch,expected_target=self.target,operator="admin",evidence="INFRA-123",quiescent=lambda:True,stopped=lambda:True)
        params.update(kwargs)
        return operator_release_quarantine(**params)
    def state(self):
        with sqlite3.connect(self.ledger) as db:
            return db.execute("SELECT state FROM repair_transactions WHERE dispatch_id=?",(self.dispatch,)).fetchone()[0]
    def test_release_preserves_history_and_no_success_learning(self):
        self.assertEqual(self.release(),"operator_released")
        self.assertEqual(self.state(),"operator_released")
        self.assertEqual(self.release(),"not_closed")
        with sqlite3.connect(self.agent) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT state FROM recovery_reservation_history ORDER BY seq").fetchall(),[("claimed",),("operator_released",)])
        with sqlite3.connect(self.ledger) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT target,operator,evidence FROM operator_quarantine_release").fetchone(),(self.target,"admin","INFRA-123"))
    def test_wrong_identity_or_evidence_never_releases(self):
        self.assertEqual(self.release(expected_target="service:dns2"),"executor_target_unverified")
        self.assertEqual(self.release(evidence="INFRA-456"),"closure_mismatch")
        self.assertEqual(self.release(stopped=lambda:False),"blocked")
        self.assertEqual(self.release(quiescent=lambda:False),"blocked")
        self.assertEqual(self.state(),"operator_closed")
    def test_invalid_input_and_untrusted_database(self):
        for args in ({"kind":"bad"},{"dispatch":"bad"},{"operator":"bad name"},{"expected_target":"docker:dns1"}):
            with self.subTest(args=args),self.assertRaises(ValueError):
                self.release(**args)
        self.agent.chmod(0o644)
        with self.assertRaises(ValueError):
            self.release()
        self.assertEqual(self.state(),"operator_closed")
    def test_active_case_and_wrong_reservation(self):
        with sqlite3.connect(self.agent) as db:
            db.execute("UPDATE resolver_cases SET phase='dispatching'")
        self.assertEqual(self.release(),"case_active")
        with sqlite3.connect(self.agent) as db:
            db.execute("UPDATE resolver_cases SET phase='escalated'")
            db.execute("UPDATE recovery_reservations SET state='claimed'")
        self.assertEqual(self.release(),"reservation_mismatch")
        with sqlite3.connect(self.agent) as db:
            db.execute("DELETE FROM recovery_reservations")
        self.assertEqual(self.release(),"reservation_missing")
        self.assertEqual(self.state(),"operator_closed")
    def test_interrupted_release_keeps_executor_quarantined_and_can_resume(self):
        self.assertEqual(self.release(stopped=Mock(side_effect=[True,True,False])),"executor_still_quarantined")
        self.assertEqual(self.state(),"operator_closed")
        with sqlite3.connect(self.agent) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],0)
        self.assertEqual(self.release(),"operator_released")
        self.assertEqual(self.state(),"operator_released")
    def test_stop_revoked_before_agent_commit(self):
        self.assertEqual(self.release(stopped=Mock(side_effect=[True,False])),"blocked")
        self.assertEqual(self.state(),"operator_closed")
        with sqlite3.connect(self.agent) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],1)

    def test_exact_network_and_maintenance_binding(self):
        import hashlib
        from resolver.transaction_recovery import operator_close_transaction
        for kind,prefix,schema,values,identity in [
            ("access","network","access_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL)",(self.dispatch,"core","ether5",10),"core:ether5"),
            ("maintenance","maintenance","maintenance_claims(dispatch TEXT PRIMARY KEY,device TEXT,kind TEXT,created REAL,resource TEXT)",(self.dispatch,"nas","plex",10,"plex"),"plex:nas:plex"),
        ]:
            with self.subTest(kind=kind):
                ledger=self.base/("automatic-"+kind+".sqlite")
                ledger.touch(mode=0o600)
                table=schema.split("(")[0]
                with sqlite3.connect(ledger) as db:
                    db.execute("CREATE TABLE "+schema)
                    db.execute("INSERT INTO "+table+" VALUES ("+",".join("?" for _ in values)+")",values)
                target=prefix+":"+hashlib.sha256(identity.encode()).hexdigest()
                with sqlite3.connect(self.agent) as db:
                    db.execute("DELETE FROM recovery_reservations")
                    db.execute("INSERT INTO recovery_reservations VALUES (?,'incident',1,?,10,'quarantined')",(target,self.dispatch))
                self.assertEqual(operator_close_transaction(self.base,kind,self.dispatch,"claim_without_transaction",10,"admin","INFRA-123",lambda:True,lambda:True),"operator_closed")
                self.assertEqual(self.release(kind=kind,expected_target=prefix+":"+"0"*64),"executor_target_unverified")
                self.assertEqual(self.release(kind=kind,expected_target=target),"operator_released")

    def test_legacy_maintenance_claim_without_resource_stays_quarantined(self):
        from resolver.transaction_recovery import operator_close_transaction
        ledger=self.base/"automatic-maintenance.sqlite"
        ledger.touch(mode=0o600)
        with sqlite3.connect(ledger) as db:
            db.execute("CREATE TABLE maintenance_claims(dispatch TEXT PRIMARY KEY,device TEXT,kind TEXT,created REAL)")
            db.execute("INSERT INTO maintenance_claims VALUES (?,'nas','plex',10)",(self.dispatch,))
        self.assertEqual(operator_close_transaction(self.base,"maintenance",self.dispatch,"claim_without_transaction",10,"admin","INFRA-123",lambda:True,lambda:True),"operator_closed")
        self.assertEqual(self.release(kind="maintenance",expected_target="maintenance:"+"0"*64),"executor_target_unverified")
