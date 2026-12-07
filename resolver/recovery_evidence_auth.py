"""Authenticated evidence admission, not physical proof or write authorization.

Keys and expected context must be provisioned by a trusted caller independently
of the envelope. Replay state must live in a single trusted persistent database.
"""
import hashlib
import hmac
import json
import math
import re
import secrets

FIELDS={"source","key_id","incident","generation","device","dispatch","kind"}
KINDS={"dns_recovery","mikrotik_poe","mikrotik_port"}
ID=re.compile(r"[A-Za-z0-9_.:-]{1,128}")
HEX=re.compile(r"[a-f0-9]{64}")


def validate_context(context):
    if not isinstance(context,dict) or set(context)!=FIELDS:
        raise ValueError("Invalid evidence context")
    for field in ("source","key_id","incident","device"):
        if not isinstance(context[field],str) or not ID.fullmatch(context[field]):
            raise ValueError("Invalid evidence identity")
    if type(context["generation"]) is not int or not 1<=context["generation"]<2**63:
        raise ValueError("Invalid generation")
    if not isinstance(context["dispatch"],str) or not HEX.fullmatch(context["dispatch"]) or context["kind"] not in KINDS:
        raise ValueError("Invalid dispatch or evidence kind")


def canonical(value):
    raw=json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False,ensure_ascii=True).encode("ascii")
    if len(raw)>262144:
        raise ValueError("Evidence exceeds limit")
    return raw


def mac(key,body):
    if not isinstance(key,bytes) or len(key)!=32:
        raise ValueError("Expected 32-byte evidence key")
    return hmac.new(key,b"infraops:recovery-evidence:v1\x00"+canonical(body),hashlib.sha256).hexdigest()


def sign(context,payload,key,*,observed):
    validate_context(context)
    if type(observed) not in (int,float) or not math.isfinite(observed) or observed<0:
        raise ValueError("Invalid observation time")
    if not isinstance(payload,dict):
        raise ValueError("Invalid evidence payload")
    body={"version":1,"context":dict(context),"observed":observed,
          "nonce":secrets.token_hex(32),"payload_sha256":hashlib.sha256(canonical(payload)).hexdigest()}
    return {**body,"mac":mac(key,body)}


def verify(envelope,expected,payload,key,*,now,started):
    try:
        validate_context(expected)
        if not isinstance(envelope,dict) or set(envelope)!={"version","context","observed","nonce","payload_sha256","mac"} or type(envelope["version"]) is not int or envelope["version"]!=1:
            return False
        validate_context(envelope["context"])
        if envelope["context"]!=expected:
            return False
        if not isinstance(payload,dict):
            return False
        for name in ("nonce","payload_sha256","mac"):
            if not isinstance(envelope[name],str) or not HEX.fullmatch(envelope[name]):
                return False
        observed=envelope["observed"]
        if any(type(t) not in (int,float) or not math.isfinite(t) for t in (started,now,observed)) or not 0<=started<observed<=now or now-observed>30:
            return False
        if not hmac.compare_digest(envelope["payload_sha256"],hashlib.sha256(canonical(payload)).hexdigest()):
            return False
        body={k:v for k,v in envelope.items() if k!="mac"}
        return hmac.compare_digest(envelope["mac"],mac(key,body))
    except Exception:
        return False


def admit(db,envelope,expected,payload,key,*,now,started):
    """Caller owns BEGIN IMMEDIATE and must commit before relying on admission."""
    if not db.in_transaction or not verify(envelope,expected,payload,key,now=now,started=started):
        return False
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS authenticated_recovery_evidence (
            source TEXT NOT NULL,key_id TEXT NOT NULL,nonce TEXT NOT NULL,
            dispatch TEXT NOT NULL,kind TEXT NOT NULL,observed REAL NOT NULL,
            envelope TEXT NOT NULL,PRIMARY KEY(source,key_id,nonce),
            UNIQUE(source,key_id,dispatch,kind))""")
        return db.execute("""INSERT OR IGNORE INTO authenticated_recovery_evidence
            VALUES (?,?,?,?,?,?,?)""",(expected["source"],expected["key_id"],envelope["nonce"],
            expected["dispatch"],expected["kind"],envelope["observed"],canonical(envelope).decode("ascii"))).rowcount==1
    except Exception:
        return False
