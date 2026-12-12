"""Advisory DNS zone comparison. Never issues DNS updates or deletes.

Input is a complete, explicitly enrolled zone snapshot, not an API adapter.
Baseline provenance and completeness assertions require external verification.
"""
import math
import hashlib
import json

TYPES={"A","AAAA","CNAME","MX","TXT","PTR","NS","SRV","CAA","SOA"}
MAX_RECORDS=10000


def normalize(snapshot):
    import dns.name
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype
    if not isinstance(snapshot,dict) or set(snapshot)!={"zone","serial","complete","records"} or snapshot["complete"] is not True:
        raise ValueError("Complete zone snapshot required")
    if not isinstance(snapshot["zone"],str) or not snapshot["zone"].endswith("."):
        raise ValueError("Absolute zone required")
    zone=dns.name.from_text(snapshot["zone"]).canonicalize()
    if zone==dns.name.root:
        raise ValueError("Root zone not supported")
    serial=snapshot["serial"]
    if type(serial) is not int or not 0<=serial<2**32:
        raise ValueError("Invalid SOA serial")
    records=snapshot["records"]
    if not isinstance(records,list) or len(records)>MAX_RECORDS:
        raise ValueError("Invalid record inventory")
    sets={}
    soa=[]
    for row in records:
        if not isinstance(row,dict) or set(row)!={"owner","type","ttl","data"}:
            raise ValueError("Invalid record")
        owner,kind,ttl,data=(row[k] for k in ("owner","type","ttl","data"))
        if not isinstance(owner,str) or not owner.endswith(".") or kind not in TYPES or type(ttl) is not int or not 0<=ttl<=2147483647 or not isinstance(data,str) or len(data)>4096:
            raise ValueError("Invalid record fields")
        name=dns.name.from_text(owner).canonicalize()
        if not name.is_subdomain(zone):
            raise ValueError("Out-of-zone record")
        rdata=dns.rdata.from_text(dns.rdataclass.IN,dns.rdatatype.from_text(kind),data,origin=zone,relativize=False)
        canonical=rdata.to_digestable(origin=zone).hex()
        if kind=="SOA":
            if name!=zone or rdata.serial!=serial:
                raise ValueError("SOA identity mismatch")
            soa.append(canonical)
        key=(name.to_text(),kind)
        rrset=sets.setdefault(key,{"ttl":ttl,"values":set()})
        if rrset["ttl"]!=ttl or canonical in rrset["values"]:
            raise ValueError("Duplicate or inconsistent RRset")
        rrset["values"].add(canonical)
    if len(soa)!=1 or (zone.to_text(),"NS") not in sets:
        raise ValueError("Apex SOA and NS required")
    owners={}
    for owner,kind in sets:
        owners.setdefault(owner,set()).add(kind)
    if any("CNAME" in kinds and len(kinds)>1 for kinds in owners.values()):
        raise ValueError("CNAME conflict")
    # A CNAME owner must have exactly one canonical alias target.
    # Agreement between two malformed snapshots is not a valid baseline.
    if any(kind=="CNAME" and len(rrset["values"])!=1
           for (_,kind),rrset in sets.items()):
        raise ValueError("Multiple CNAME targets")
    return zone.to_text(),serial,sets


def serial_relation(candidate,reference):
    diff=(candidate-reference)%2**32
    return "equal" if diff==0 else "ambiguous" if diff==2**31 else "newer" if diff<2**31 else "older"


def review_zone(baseline,observed):
    report={"status":"UNVERIFIED","authority":"none","automatic_sync":False,
            "write_authorized":False,"delete_authorized":False,"baseline_provenance_verified":False,
            "proposals":[]}
    try:
        zone,serial,expected=normalize(baseline)
        actual_zone,actual_serial,current=normalize(observed)
        if zone!=actual_zone:
            return report
        changes=[]
        for key in sorted(expected.keys()|current.keys()):
            left,right=expected.get(key),current.get(key)
            if left==right:
                continue
            if key[1]=="SOA":
                action="review_soa"
            elif right is None:
                action="review_missing_rrset"
            elif left is None:
                action="review_extra_rrset_no_delete"
            else:
                action="review_rrset_difference"
            changes.append({"owner":key[0],"type":key[1],"action":action,
                "ttl_changed":left is not None and right is not None and left["ttl"]!=right["ttl"]})
        report.update(status="DRIFT" if changes else "MATCHED",zone=zone,
            serial_relation=serial_relation(actual_serial,serial),proposals=changes)
    except Exception:
        pass
    return report
