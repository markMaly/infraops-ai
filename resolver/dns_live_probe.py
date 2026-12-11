"""Read-only direct DNS probes. No recovery or configuration write authority."""
import ipaddress
import math
import re
import time

def dns_probe_enrollment(entries):
    if not isinstance(entries,list) or len(entries)!=2:
        raise ValueError("Exactly two DNS probe targets required")
    roles=set()
    addresses=set()
    result=[]
    for row in entries:
        if not isinstance(row,dict) or set(row)!={"role","device","address","name","expected_a"}:
            raise ValueError("Invalid DNS probe enrollment")
        role=row["role"]
        if role not in ("dns1","dns2") or role in roles:
            raise ValueError("Duplicate DNS role")
        if not isinstance(row["device"],str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",row["device"]):
            raise ValueError("Invalid DNS device")
        address=ipaddress.IPv4Address(row["address"])
        if not address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast or address in addresses:
            raise ValueError("Distinct private DNS addresses required")
        name=row["name"]
        if not isinstance(name,str) or len(name)>253 or not re.fullmatch(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?",name):
            raise ValueError("Explicit DNS canary FQDN required")
        expected=str(ipaddress.IPv4Address(row["expected_a"]))
        result.append(dict(row,address=str(address),name=name.lower().rstrip(".")+".",expected_a=expected))
        roles.add(role)
        addresses.add(address)
    if len({r["device"].lower() for r in result})!=2 or len({(r["name"],r["expected_a"]) for r in result})!=1:
        raise ValueError("Distinct devices and a shared exact canary required")
    return result

def dns_direct_query_evidence(target,transport):
    """Return actual answer records, not an echo of the expected record."""
    if transport not in ("udp","tcp"):
        raise ValueError("Unsupported DNS transport")
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.flags
    request=dns.message.make_query(target["name"],dns.rdatatype.A)
    query=dns.query.udp if transport=="udp" else dns.query.tcp
    started=time.time()
    response=query(request,target["address"],port=53,timeout=3)
    finished=time.time()
    valid=(request.is_response(response) and response.rcode()==dns.rcode.NOERROR
           and not response.flags&dns.flags.TC)
    values=[]
    if valid:
        for rr in response.answer:
            if rr.name==request.question[0].name and rr.rdtype==dns.rdatatype.A:
                values.extend(r.address for r in rr)
    return {"transport":transport,"queried_address":target["address"],
            "name":str(request.question[0].name),"answers":sorted(set(values)),
            "observed":started,"finished":finished,
            "ok":bool(valid and set(values)=={target["expected_a"]}
                      and 0<=finished-started<=5),"authority":"none"}

def dns_direct_query(target,transport):
    return dns_direct_query_evidence(target,transport)["ok"]


def dns_live_observations(enrollment,query=dns_direct_query,clock=time.time):
    rows=dns_probe_enrollment(enrollment)
    result={}
    for target in rows:
        outcomes={}
        source_times={}
        for transport in ("udp","tcp"):
            started=clock()
            try:
                value=query(dict(target),transport)
                ended=clock()
                if type(started) in (int,float) and type(ended) in (int,float) and math.isfinite(started) and math.isfinite(ended) and 0<=ended-started<=5:
                    outcomes[transport]=value if type(value) is bool else None
                    source_times[transport]=started
                else:
                    outcomes[transport]=None
            except Exception:
                outcomes[transport]=None
        finished=clock()
        for transport in ("udp","tcp"):
            if transport not in source_times or not 0<=finished-source_times[transport]<=15:
                outcomes[transport]=None
        result[target["role"]]={"device":target["device"],"address":target["address"],"observed":min(source_times.values()) if source_times else None,
            "available":True if all(v is True for v in outcomes.values()) else False if any(v is False for v in outcomes.values()) else None,
            "independent_dns_health":all(v is True for v in outcomes.values()),"dns_transports":outcomes,"transport_source_times":source_times,"doh":None,"dot":None,
            "authority":"none"}
    return result
