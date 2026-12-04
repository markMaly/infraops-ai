#!/usr/bin/env python3
"""Central permit authority. Bind behind a trusted TLS reverse proxy.
No remote start/stop or configuration mutation endpoint is exposed.
"""
import hmac
import json
import os
import re
import stat
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from resolver.executor_guard import unified_executor_stop_active as executor_stop_active

CONFIG="/etc/infraops/stop-authority-server.json"
ALLOW="/run/infraops-executor/distributed-allow"

def permit_enabled(path=ALLOW):
    try:
        s=Path(path).lstat()
        return stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and not executor_stop_active()
    except Exception:
        return False

def clients(path=CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"r") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077:
            raise ValueError("Private authority configuration required")
        c=json.loads(f.read(16385))
    if not isinstance(c,dict) or len(c)>64:
        raise ValueError("Invalid clients")
    for name,v in c.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",name) or not isinstance(v,dict) or set(v)!={"token","scopes"} or not isinstance(v["token"],str) or not re.fullmatch(r"[a-f0-9]{64}",v["token"]) or not isinstance(v["scopes"],list) or not all(x in ("plex","certificate","fibaro","wan","watchdog") for x in v["scopes"]):
            raise ValueError("Invalid client")
    return c

def permit(body,authorization,enrollment,enabled=permit_enabled):
    if not isinstance(body,dict) or set(body)!={"client","nonce","scope"}:
        return None
    name,nonce,scope=(body[k] for k in ("client","nonce","scope"))
    if not all(isinstance(v,str) for v in (name,nonce,scope)) or not re.fullmatch(r"[a-f0-9]{64}",nonce):
        return None
    c=enrollment.get(name)
    if not c or scope not in c["scopes"] or not hmac.compare_digest(authorization,"Bearer "+c["token"]):
        return None
    try:
        allow=enabled() is True
    except Exception:
        allow=False
    return {**body,"allow":allow}

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)
    def log_message(self,*args):
        pass
    def do_POST(self):
        try:
            if self.path!="/v1/permit":
                self.send_error(404)
                return
            size=int(self.headers.get("Content-Length","0"))
            if not 1<=size<=4096:
                self.send_error(400)
                return
            result=permit(json.loads(self.rfile.read(size)),self.headers.get("Authorization",""),clients())
            if result is None:
                self.send_error(403)
                return
            raw=json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length",str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except Exception:
            self.close_connection=True

def main():
    if os.geteuid()!=0:
        return 1
    ThreadingHTTPServer(("127.0.0.1",8765),Handler).serve_forever()

if __name__=="__main__":
    raise SystemExit(main())
