"""Fixed RouterOS security observations. Return only non-secret typed values."""
import re
import os
import stat

COMPLIANCE_QUERIES={
    "telnet_enabled":' /ip service print count-only where name="telnet" and disabled=no',
    "ftp_enabled":' /ip service print count-only where name="ftp" and disabled=no',
    "http_enabled":' /ip service print count-only where name="www" and disabled=no',
    "api_plain_enabled":' /ip service print count-only where name="api" and disabled=no',
    "ssh_enabled":' /ip service print count-only where name="ssh" and disabled=no',
    "https_enabled":' /ip service print count-only where name="www-ssl" and disabled=no',
    "api_tls_enabled":' /ip service print count-only where name="api-ssl" and disabled=no',
}

def compliance_parse_count(raw):
    if not isinstance(raw,bytes) or len(raw)>1024:
        raise ValueError("Invalid security observation")
    text=raw.decode("ascii").strip()
    if text not in ("0","1"):
        raise ValueError("Expected unique service count")
    return text=="1"

def routeros_compliance_dispatch(q):
    if not isinstance(q,dict) or set(q)!={"_ui","device","field"} or q["_ui"]!="routeros_compliance_read" or not isinstance(q["field"],str) or q["field"] not in COMPLIANCE_QUERIES:
        raise ValueError("Unsupported compliance request")
    config=routeros_cli_config(q["device"])
    identity=routeros_cli_identity(config)["identity"]
    if not isinstance(identity,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",identity):
        raise ValueError("Invalid target identity")
    command=':if ([/system identity get name] != "'+identity+'") do={ :error "identity changed" };'+COMPLIANCE_QUERIES[q["field"]]
    result=routeros_cli_run(config,command)
    if result.get("exit_code")!=0 or result.get("timed_out") is not False:
        return {"status":"unavailable"}
    fd=os.open(result["output"]["stdout"]["path"],os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Unsafe output file")
        value=compliance_parse_count(stream.read(1025))
    return {"status":"observed","device":q["device"],"field":q["field"],"value":value}
