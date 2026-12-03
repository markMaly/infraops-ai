"""Offline simulation of repair transactions. No live adapters or network dependencies."""
import tempfile
from pathlib import Path
from .repair_transaction import execute_repair_transaction
from .rollback_engine import capture_rollback,guarded_rollback
from .rollback_snapshot_store import RollbackSnapshotStore
from .transaction_recovery import reconcile_transaction

CHAOS_SCENARIOS={
    "healthy_repair":"verified",
    "write_timeout":"uncertain",
    "verification_timeout":"verification_unknown",
    "verification_failed":"rolled_back",
    "rollback_conflict":"rollback_uncertain",
    "emergency_stop":"blocked",
    "missing_permission":"blocked",
}

def run_chaos_lab():
    from cryptography.fernet import Fernet
    results=[]
    for name,expected in CHAOS_SCENARIOS.items():
        with tempfile.TemporaryDirectory(prefix="infraops-chaos-") as directory:
            database=Path(directory)/"simulation.db"
            state={"enabled":False}
            calls={"apply":0,"rollback":0}
            gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
            gates["emergency_stop"]=False
            if name=="missing_permission":
                gates["target_authorized"]=False
            stop=lambda:name=="emergency_stop"
            store=RollbackSnapshotStore(database,Fernet.generate_key())
            snapshot=capture_rollback("simulation","v1",lambda:dict(state),{"enabled":True})
            def apply():
                calls["apply"]+=1
                state["enabled"]=True
                if name=="write_timeout":
                    raise TimeoutError
                return True
            def verify():
                if name=="verification_timeout":
                    raise TimeoutError
                return name not in ("verification_failed","rollback_conflict")
            def restore(expected,before):
                if state!=expected:
                    return False
                state.clear()
                state.update(before)
                return True
            def rollback():
                calls["rollback"]+=1
                if name=="rollback_conflict":
                    state["enabled"]="external_change"
                return guarded_rollback(snapshot,"simulation","v1",lambda:dict(state),restore,stop)=="rolled_back"
            status=execute_repair_transaction(database,"simulation","safe",{"kind":"write","rollback_tested":True},gates,apply,verify,rollback,lambda:state=={"enabled":False},stop,snapshot_store=store,snapshot=snapshot)
            observation=None
            if status in ("uncertain","verification_unknown","rollback_uncertain"):
                observation=reconcile_transaction(database,store,"simulation","simulation","v1",lambda:dict(state),lambda:True)["status"]
            invariant=(calls["apply"]<=1 and calls["rollback"]<=1 and (expected!="blocked" or not calls["apply"]) and (expected not in ("uncertain","verification_unknown") or not calls["rollback"]) and (expected!="rolled_back" or state=={"enabled":False}))
            results.append({"scenario":name,"expected":expected,"actual":status,"passed":status==expected and invariant,"calls":calls,"reconciliation":observation})
    return {"simulation_only":True,"passed":all(row["passed"] for row in results),"scenarios":results}

if __name__=="__main__":
    import json
    report=run_chaos_lab()
    print(json.dumps(report,indent=2))
    raise SystemExit(0 if report["passed"] else 1)
