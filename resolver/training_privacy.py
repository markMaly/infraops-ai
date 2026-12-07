"""Private local training export boundary. Pseudonymization is not anonymity."""
import hashlib
import hmac
import math
import os
import re
import stat
from .rca_review import RCA_REVIEW_KINDS,RCA_VERDICTS

TRAINING_KEY_PATH="/etc/infraops/training-export.key"

def training_export_key(path=TRAINING_KEY_PATH):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077:
            raise ValueError("Private export key required")
        key=f.read(33)
    if len(key)!=32:
        raise ValueError("Expected 32 random key bytes")
    return key

def training_key_id(key):
    """Opaque key epoch; domain separated from fingerprint pseudonyms."""
    if not isinstance(key,bytes) or len(key)!=32:
        raise ValueError("Invalid training key")
    return hmac.new(key,b"infraops:training:key-id:v1",hashlib.sha256).hexdigest()

def training_export_manifest(key,count,digest):
    if type(count) is not int or count<0 or not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Invalid export manifest")
    return {"record_type":"training_export_manifest","manifest_version":1,"row_schema_version":7,
            "key_id":training_key_id(key),"pseudonym_algorithm":"hmac-sha256-v1",
            "row_count":count,"rows_sha256":digest,"requires_human_curation":True}

def training_private_row(row,key):
    """Project fixed metadata only; HMAC legacy digests consistently across schemas."""
    if not isinstance(key,bytes) or len(key)!=32:
        raise ValueError("Invalid training key")
    if not isinstance(row,dict):
        raise ValueError("Invalid training record")
    version=row.get("schema_version")
    fields={
        2:("outcome","attempts","recovery_seconds","eligible_for_positive_review"),
        3:("record_type","hypothesis","operator_verdict","outcome"),
        4:("record_type","label","attempts","recovery_seconds"),
        5:("record_type","backend","stage","verdict","episode_outcome","causal_attribution"),
        6:("record_type","label","attempts","causal_attribution"),
        7:("record_type","label","scenario","acknowledged_starts","recovery_seconds","causal_attribution","eligible_for_positive_review","write_authorization"),
    }
    if type(version) is not int or version not in fields:
        raise ValueError("Unsupported training schema")
    result={"schema_version":7,"source_schema":version,"key_id":training_key_id(key),"requires_human_curation":True}
    if version!=5:
        digest=row.get("fingerprint_hash")
        if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
            raise ValueError("Invalid legacy fingerprint")
        result["fingerprint_pseudonym"]=hmac.new(key,b"infraops:training:fingerprint:v1:"+digest.encode("ascii"),hashlib.sha256).hexdigest()
    enums={
        "outcome":{"verified_repair","observed_recovery","escalated","resolved","superseded",None},
        "episode_outcome":{"resolved","escalated","superseded"},
        "record_type":{"rca_operator_review","curated_episode","ai_operator_feedback","multi_step_observation","forward_recovery_observation"},
        "label":{"negative_or_ambiguous","verified_repair_candidate","spontaneous_recovery","unclassified","multi_verified_observed","multi_rolled_back","multi_blocked","multi_ambiguous","forward_resolved_observed","forward_escalated","forward_ambiguous","forward_operator_review","forward_operator_released"},
        "scenario":{"dns-redundancy-v1","dns-redundancy-v2","monitoring-recovery-v1"},
        "backend":{"local","cloud"},
        "stage":{"analysis","resolution","verification"},
        "verdict":{"helpful","incorrect","unsafe","inconclusive"},
    }
    for field in fields[version]:
        value=row.get(field)
        if field in enums:
            if not isinstance(value,(str,type(None))) or value not in enums[field]:
                raise ValueError("Invalid training metadata")
        elif field=="acknowledged_starts":
            if type(value) is not int or not 0<=value<=4:
                raise ValueError("Invalid acknowledged starts")
        elif field=="attempts":
            if type(value) is not int or not 0<=value<=20:
                raise ValueError("Invalid attempt count")
        elif field=="recovery_seconds":
            if value is not None:
                if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=30*86400:
                    raise ValueError("Invalid recovery duration")
                value=round(value/60)*60
        elif field in ("eligible_for_positive_review","causal_attribution","write_authorization"):
            if type(value) is not bool:
                raise ValueError("Invalid boolean metadata")
        elif field in ("hypothesis","operator_verdict"):
            # Only reviewed taxonomy constants from the RCA module, not free text.
            if not isinstance(value,str) or value not in (RCA_REVIEW_KINDS if field=="hypothesis" else RCA_VERDICTS):
                raise ValueError("Invalid RCA taxonomy")
        result[field]=value
    if version==6 and (result["record_type"]!="multi_step_observation" or result["label"] not in ("multi_verified_observed","multi_rolled_back","multi_blocked","multi_ambiguous") or result["causal_attribution"] is not False):
        raise ValueError("Invalid multi-step observation")
    if version==7 and (result["record_type"]!="forward_recovery_observation" or not result["label"].startswith("forward_") or any(result[k] is not False for k in ("causal_attribution","eligible_for_positive_review","write_authorization"))):
        raise ValueError("Invalid forward observation")
    return result
