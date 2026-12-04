"""Executor-side projection of fixed RouterOS read-only topology queries."""
import re
import shlex
import os
import stat

TOPOLOGY_FIELDS={
    "neighbors":("/ip/neighbor",("interface","identity","mac-address","address","discovered-by")),
    "arp":("/ip/arp",("address","mac-address","interface")),
    "fdb":("/interface/bridge/host",("mac-address","on-interface","bridge")),
}

def topology_parse(kind,raw):
    import ipaddress
    if kind not in TOPOLOGY_FIELDS or len(raw)>262144:
        raise ValueError("Invalid topology response")
    fields=TOPOLOGY_FIELDS[kind][1]
    result=[]
    # RouterOS print terse: one indexed entry per line; reject continuation or unknown format.
    for line in raw.splitlines():
        if not re.match(r"^\s*\d+\s",line):
            continue
        row={}
        for token in shlex.split(line):
            key,sep,value=token.partition("=")
            if not sep or key not in fields:
                continue
            if len(value)>128 or not re.fullmatch(r"[A-Za-z0-9_.:/,%+ @-]+",value):
                continue
            if key=="mac-address" and not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}",value):
                continue
            if key=="address":
                try: value=str(ipaddress.ip_address(value))
                except ValueError: continue
            row[key]=value
        if kind=="neighbors" and row.get("interface") and row.get("identity") and row.get("mac-address"):
            result.append(row)
        elif kind=="arp" and row.get("address") and row.get("mac-address"):
            result.append(row)
        elif kind=="fdb" and row.get("mac-address") and row.get("on-interface"):
            result.append(row)
        if len(result)>500:
            raise ValueError("Topology entry limit")
    return result

def routeros_topology_dispatch(q):
    if set(q)!={"_ui","device","kind"} or q["kind"] not in TOPOLOGY_FIELDS:
        raise ValueError("Invalid topology request")
    kind=q["kind"]
    config=routeros_cli_config(q["device"])
    before=routeros_cli_identity(config)
    identity=before["identity"]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",identity):
        raise ValueError("Unsupported identity format")
    command=':if ([/system identity get name] != "'+identity+'") do={ :error "identity changed" }; '+TOPOLOGY_FIELDS[kind][0]+"/print terse without-paging"
    result=routeros_cli_run(config,command)
    if result.get("exit_code")!=0 or result.get("timed_out") is not False:
        return {"status":"unavailable"}
    path=result["output"]["stdout"]["path"]
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Unsafe output file")
        raw=stream.read(262145)
    rows=topology_parse(kind,raw.decode("utf-8",errors="strict"))
    return {"status":"observed","device":q["device"],"identity":identity,"kind":kind,"rows":rows}
