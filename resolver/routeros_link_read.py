"""Fixed, non-secret observations for administrator-enrolled Ethernet interfaces."""
import re
import os
import stat

def link_read_parse(raw):
    if not isinstance(raw,bytes) or len(raw)>1024:
        raise ValueError("Invalid link response")
    parts=raw.decode("ascii").strip().split(",")
    if len(parts)!=3 or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}",parts[0]) or any(v not in ("true","false") for v in parts[1:]):
        raise ValueError("Unverified link response")
    return {"object_id":parts[0],"disabled":parts[1]=="true","running":parts[2]=="true"}

def routeros_link_dispatch(q):
    if not isinstance(q,dict) or set(q)!={"_ui","device","interface"} or q["_ui"]!="routeros_link_read":
        raise ValueError("Invalid link request")
    port=q["interface"]
    if not isinstance(port,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",port):
        raise ValueError("Invalid interface selector")
    config=routeros_cli_config(q["device"])
    allowed=config.get("recovery_interfaces",[])
    if not isinstance(allowed,list) or port not in allowed:
        raise ValueError("Interface not enrolled")
    identity=routeros_cli_identity(config)["identity"]
    if not isinstance(identity,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",identity):
        raise ValueError("Invalid target identity")
    command=':if ([/system identity get name] != "'+identity+'") do={ :error "identity changed" }; :local p [/interface ethernet find where name="'+port+'"]; :if ([:len $p] != 1) do={ :error "interface not unique" }; :local d [/interface ethernet get $p disabled]; :local r [/interface ethernet get $p running]; :put ([:tostr $p].",".[:tostr $d].",".[:tostr $r])'
    result=routeros_cli_run(config,command)
    if result.get("exit_code")!=0 or result.get("timed_out") is not False:
        return {"status":"unavailable"}
    fd=os.open(result["output"]["stdout"]["path"],os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Unsafe output file")
        state=link_read_parse(stream.read(1025))
    return {"status":"observed","device":q["device"],"interface":port,**state}
