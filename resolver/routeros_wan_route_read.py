"""Fixed read-only projection of enrolled IPv4 default routes and scheduler.

No route modification, script execution or script source retrieval.
"""
import os
import re
import stat

def wan_route_selector(value):
    return isinstance(value,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",value))

def wan_route_spec(value):
    if not isinstance(value,dict) or set(value)!={"table","primary_comment","backup_comment","scheduler"} or not all(wan_route_selector(v) for v in value.values()) or value["primary_comment"]==value["backup_comment"]:
        raise ValueError("Invalid WAN routing enrollment")
    return value

def wan_route_command(identity,spec):
    wan_route_spec(spec)
    if not isinstance(identity,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",identity):
        raise ValueError("Invalid router identity")
    parts=[':if ([/system identity get name] != "'+identity+'") do={ :error "identity changed" }']
    for label,key in (("primary","primary_comment"),("backup","backup_comment")):
        parts.append(':local '+label+' [/ip route find where dst-address="0.0.0.0/0" and routing-table="'+spec["table"]+'" and comment="'+spec[key]+'"]')
        parts.append(':if ([:len $'+label+'] != 1) do={ :error "route not unique" }')
        parts.append(':put ("'+label+',".[:tostr [/ip route get $'+label+' disabled]].",".[:tostr [/ip route get $'+label+' active]].",".[:tostr [/ip route get $'+label+' distance]])')
    parts.append(':local sched [/system scheduler find where name="'+spec["scheduler"]+'"]')
    parts.append(':if ([:len $sched] != 1) do={ :error "scheduler not unique" }')
    parts.append(':put ("scheduler,".[:tostr [/system scheduler get $sched disabled]].",".[:tostr [/system scheduler get $sched run-count]])')
    return "; ".join(parts)

def wan_route_parse(raw):
    if not isinstance(raw,bytes) or len(raw)>1024:
        raise ValueError("Invalid route output size")
    rows={}
    for line in raw.decode("ascii").strip().splitlines():
        p=line.split(",")
        if not p or p[0] in rows:
            raise ValueError("Duplicate route observation")
        if p[0] in ("primary","backup") and len(p)==4 and p[1] in ("true","false") and p[2] in ("true","false") and re.fullmatch(r"[0-9]{1,3}",p[3]) and 0<=int(p[3])<=255:
            disabled,active=p[1]=="true",p[2]=="true"
            if disabled and active:
                raise ValueError("Inconsistent route state")
            rows[p[0]]={"disabled":disabled,"active":active,"distance":int(p[3])}
        elif p[0]=="scheduler" and len(p)==3 and p[1] in ("true","false") and re.fullmatch(r"[0-9]{1,12}",p[2]):
            rows[p[0]]={"disabled":p[1]=="true","run_count":int(p[2])}
        else:
            raise ValueError("Unknown route output")
    if set(rows)!={"primary","backup","scheduler"}:
        raise ValueError("Incomplete route observation")
    return rows

def routeros_wan_route_dispatch(q):
    if not isinstance(q,dict) or set(q)!={"_ui","device","profile"} or q["_ui"]!="routeros_wan_route_read" or not all(wan_route_selector(q[k]) for k in ("device","profile")):
        raise ValueError("Invalid WAN route request")
    config=routeros_cli_config(q["device"])
    profiles=config.get("wan_route_profiles",{})
    if not isinstance(profiles,dict) or q["profile"] not in profiles:
        raise ValueError("WAN route profile not enrolled")
    identity=routeros_cli_identity(config)["identity"]
    command=wan_route_command(identity,profiles[q["profile"]])
    result=routeros_cli_run(config,command)
    if result.get("exit_code")!=0 or result.get("timed_out") is not False:
        return {"status":"unavailable"}
    fd=os.open(result["output"]["stdout"]["path"],os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Unsafe output file")
        rows=wan_route_parse(stream.read(1025))
    return {"status":"observed","device":q["device"],"profile":q["profile"],**rows}
