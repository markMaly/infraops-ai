"""Physical identity review only. No enrollment grants production write authority."""
import hashlib
import json
import math
import re
import time

FIELDS={"device","identity","serial","port","mac","object_id","endpoint",
        "role","management_path_id","topology_sha256"}
TOKEN=re.compile(r"[A-Za-z0-9_.-]{1,128}")
MAC=re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
SHA=re.compile(r"[a-f0-9]{64}")


def validate(entries):
    if not isinstance(entries,list) or not 1<=len(entries)<=256:
        raise ValueError("Invalid enrollment inventory")
    result=[]
    ports=set()
    objects=set()
    macs=set()
    endpoints=set()
    devices={}
    serials={}
    identities={}
    for raw in entries:
        if not isinstance(raw,dict) or set(raw)!=FIELDS:
            raise ValueError("Invalid enrollment fields")
        row=dict(raw)
        for key in ("device","identity","serial","port","endpoint","management_path_id"):
            if not isinstance(row[key],str) or not TOKEN.fullmatch(row[key]):
                raise ValueError("Invalid enrollment identifier")
        if not isinstance(row["object_id"],str) or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}",row["object_id"]):
            raise ValueError("Invalid object identity")
        if not isinstance(row["mac"],str) or not MAC.fullmatch(row["mac"]):
            raise ValueError("Invalid port MAC")
        row["mac"]=row["mac"].lower()
        if row["mac"] in ("00:00:00:00:00:00","ff:ff:ff:ff:ff:ff") or int(row["mac"][:2],16)&1:
            raise ValueError("Invalid unicast MAC")
        if not isinstance(row["topology_sha256"],str) or not SHA.fullmatch(row["topology_sha256"]):
            raise ValueError("Invalid topology digest")
        if row["role"]!="access":
            raise ValueError("Only access ports eligible")
        device=row["device"].lower()
        serial=row["serial"].lower()
        identity=row["identity"].lower()
        physical=(serial,row["port"].lower())
        obj=(serial,row["object_id"].lower())
        if physical in ports or obj in objects or row["mac"] in macs or row["endpoint"].lower() in endpoints:
            raise ValueError("Ambiguous physical enrollment")
        if device in devices and devices[device]!=(serial,row["identity"]):
            raise ValueError("Conflicting device identity")
        if serial in serials and serials[serial]!=device:
            raise ValueError("Device alias conflict")
        if identity in identities and identities[identity]!=serial:
            raise ValueError("RouterOS identity shared by different devices")
        identities[identity]=serial
        devices[device]=(serial,row["identity"])
        serials[serial]=device
        ports.add(physical)
        objects.add(obj)
        macs.add(row["mac"])
        endpoints.add(row["endpoint"].lower())
        result.append(row)
    return result


def contract(row):
    normalized=validate([row])[0]
    return hashlib.sha256(json.dumps({"schema":1,"port":normalized},sort_keys=True,
        separators=(",",":"),allow_nan=False).encode()).hexdigest()


def review(entries, device, port, observation, now=None):
    result={"status":"BLOCKED","identity_matched":False,"authority":"none",
            "write_authorized":False}
    try:
        rows=validate(entries)
        matches=[r for r in rows if r["device"]==device and r["port"]==port]
        if len(matches)!=1 or not isinstance(observation,dict):
            return result
        row=matches[0]
        now=time.time() if now is None else now
        stamp=observation.get("observed")
        if type(now) not in (int,float) or not math.isfinite(now) or type(stamp) not in (int,float) or not math.isfinite(stamp) or stamp<0 or not 0<=now-stamp<=30:
            return result
        for key,value in row.items():
            observed=observation.get(key)
            if key=="mac" and isinstance(observed,str):
                observed=observed.lower()
            if observed!=value:
                result["reason"]="identity_or_topology_mismatch"
                return result
        if any(observation.get(k) is not True for k in ("endpoint_mapped","management_independent","management_probe_verified")) or observation.get("protected") is not False:
            result["reason"]="management_or_protection_unverified"
            return result
        result.update(status="OBSERVATION_MATCHED",identity_matched=True,contract_sha256=contract(row))
    except (ValueError,TypeError,KeyError):
        result["reason"]="invalid_enrollment"
    return result
