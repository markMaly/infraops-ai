"""Reference device-local transactional resource adapter.

The protected resource and high-water fencing token share one SQLite commit.
This is a real atomic contract for SQLite-owned state, not for systemctl,
RouterOS, Docker or other external writers. No network or command interface.
A trusted provisioner owns the database and issues tokens; never expose this
class directly to model output or unauthenticated RPC.
"""
import json
import re
import sqlite3
from contextlib import closing
from .rollback_engine import canonical_state

MAX_TOKEN = 2**63-1

class DeviceFence:
    def __init__(self,database):
        self.database=database
        with self.connect() as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS device_resources (target TEXT PRIMARY KEY, token INTEGER NOT NULL, state TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS device_fence_receipts (target TEXT NOT NULL, token INTEGER NOT NULL, dispatch TEXT NOT NULL UNIQUE, expected TEXT NOT NULL, desired TEXT NOT NULL, PRIMARY KEY(target,token))")

    def connect(self):
        return closing(sqlite3.connect(self.database,timeout=5))

    @staticmethod
    def validate_target(target):
        if not isinstance(target,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",target):
            raise ValueError("Invalid resource identity")

    def provision(self,target,state):
        self.validate_target(target)
        with self.connect() as db,db:
            db.execute("INSERT INTO device_resources VALUES (?,0,?)",(target,canonical_state(state)))

    def read(self,target):
        self.validate_target(target)
        with self.connect() as db:
            row=db.execute("SELECT token,state FROM device_resources WHERE target=?",(target,)).fetchone()
        if row is None:
            raise KeyError(target)
        return row[0],json.loads(row[1])

    def compare_and_write(self,target,token,dispatch,expected,desired,*,expected_token=None):
        self.validate_target(target)
        if type(token) is not int or not 1<=token<=MAX_TOKEN:
            raise ValueError("Invalid fencing token")
        if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
            raise ValueError("Invalid dispatch")
        before,after=canonical_state(expected),canonical_state(desired)
        if before==after or set(expected)!=set(desired):
            raise ValueError("Invalid state transition")
        with self.connect() as db,db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT token,state FROM device_resources WHERE target=?",(target,)).fetchone()
            if row is None:
                return "not_enrolled"
            receipt=db.execute("SELECT target,token,expected,desired FROM device_fence_receipts WHERE dispatch=?",(dispatch,)).fetchone()
            if receipt is not None:
                return "duplicate" if receipt==(target,token,before,after) else "identity_conflict"
            if expected_token is not None and (type(expected_token) is not int or row[0]!=expected_token):
                return "generation_conflict"
            if token<=row[0]:
                return "stale"
            if row[1]!=before:
                return "state_conflict"
            changed=db.execute("UPDATE device_resources SET token=?,state=? WHERE target=? AND token=? AND state=?",(token,after,target,row[0],before)).rowcount
            if changed!=1:
                raise RuntimeError("Resource changed inside transaction")
            db.execute("INSERT INTO device_fence_receipts VALUES (?,?,?,?,?)",(target,token,dispatch,before,after))
            return "applied"

    def receipt(self,dispatch):
        """Read-only reconciliation; a receipt never authorizes replay."""
        if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
            raise ValueError("Invalid dispatch")
        with self.connect() as db:
            row=db.execute("SELECT target,token FROM device_fence_receipts WHERE dispatch=?",(dispatch,)).fetchone()
        return None if row is None else {"target":row[0],"token":row[1],"automatic_replay":False}


def atomic_resource_adapter(fence,target,dispatch,desired,checks,verify,verify_restore):
    """Build a rollback adapter for actual SQLite-owned resources only.

    The generation is captured with the baseline and checked atomically on
    apply and restore, including ABA changes. No external-device authority.
    """
    import hashlib
    fence.validate_target(target)
    if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid dispatch")
    generation,baseline=fence.read(target)
    # Freeze caller-owned state before returning callbacks.
    desired=json.loads(canonical_state(desired))
    if generation>=MAX_TOKEN-1 or set(baseline)!=set(desired):
        raise ValueError("Invalid resource transition")
    def apply(before,after):
        if canonical_state(before)!=canonical_state(baseline) or canonical_state(after)!=canonical_state(desired):
            return False
        return fence.compare_and_write(target,generation+1,hashlib.sha256((dispatch+":apply").encode()).hexdigest(),before,after,expected_token=generation)=="applied"
    def restore(before,after):
        if canonical_state(before)!=canonical_state(desired) or canonical_state(after)!=canonical_state(baseline):
            return False
        return fence.compare_and_write(target,generation+2,hashlib.sha256((dispatch+":restore").encode()).hexdigest(),before,after,expected_token=generation+1)=="applied"
    def verify_generation(expected,expected_state,health):
        if fence.read(target)!=(expected,expected_state):
            return None
        result=health()
        return result if fence.read(target)==(expected,expected_state) else None
    return {"target":target,"version":"sqlite-cas-v1","rollback_tested":True,
            "read":lambda:fence.read(target)[1],"desired":json.loads(canonical_state(desired)),
            "checks":checks,"verify":lambda:verify_generation(generation+1,desired,verify),
            "verify_restore":lambda:verify_generation(generation+2,baseline,verify_restore),
            "compare_apply":apply,"compare_restore":restore}


def atomic_resource_runbook(fence,plan_id,specifications,steps):
    """Compile fresh per-dispatch adapters from trusted resource definitions.

    This builder never enrolls resources, accepts commands, or changes state.
    Callers must supply a reviewed fixed specification and live health checks.
    """
    import hashlib
    if not isinstance(plan_id,str) or not re.fullmatch(r"[a-f0-9]{64}",plan_id):
        raise ValueError("Invalid plan identity")
    if not isinstance(steps,list) or not 1<=len(steps)<=4 or not all(isinstance(k,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",k) for k in steps) or len(set(steps))!=len(steps):
        raise ValueError("Invalid step list")
    registry={}
    targets=set()
    for i,key in enumerate(steps):
        spec=specifications[key]
        if set(spec)!={"target","desired","checks","verify","verify_restore","depends_on"}:
            raise ValueError("Invalid resource definition")
        dependencies=spec["depends_on"]
        if not isinstance(dependencies,list) or not all(isinstance(d,str) for d in dependencies) or len(set(dependencies))!=len(dependencies) or not set(dependencies)<=set(registry):
            raise ValueError("Invalid dependency order")
        if spec["target"] in targets or not all(callable(spec[k]) for k in ("checks","verify","verify_restore")):
            raise ValueError("Invalid adapter contract")
        dispatch=hashlib.sha256((plan_id+":"+str(i)).encode()).hexdigest()
        adapter=atomic_resource_adapter(fence,spec["target"],dispatch,spec["desired"],spec["checks"],spec["verify"],spec["verify_restore"])
        adapter["depends_on"]=list(dependencies)
        registry[key]=adapter
        targets.add(spec["target"])
    return registry
