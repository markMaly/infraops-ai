#!/usr/bin/env python3
"""Central permit authority. Bind behind a trusted TLS reverse proxy.
No remote start/stop or configuration mutation endpoint is exposed.
"""
import hmac
import json
import os
import re
import stat
import socket
import threading
import time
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
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"r") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o077:
            raise ValueError("Private authority configuration required")
        raw=f.read(16385)
        if len(raw)>16384:
            raise ValueError("Configuration limit")
        c=json.loads(raw)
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

class BoundedStopServer(ThreadingHTTPServer):
    """Bound admission before spawning a thread; excess sockets receive no permit."""
    daemon_threads=True
    request_queue_size=16
    def __init__(self,address,handler,*,max_workers=8,requests_per_second=16,burst=16):
        if any(type(x) is not int or not 1<=x<=256 for x in (max_workers,requests_per_second,burst)):
            raise ValueError("Invalid stop authority limits")
        self.slots=threading.BoundedSemaphore(max_workers)
        self.rate=requests_per_second
        self.burst=burst
        self.tokens=float(burst)
        self.last_refill=time.monotonic()
        self.admission_lock=threading.Lock()
        super().__init__(address,handler)
    def process_request(self,request,client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        admitted=False
        handed_off=False
        try:
            with self.admission_lock:
                now=time.monotonic()
                self.tokens=min(self.burst,self.tokens+max(0,now-self.last_refill)*self.rate)
                self.last_refill=now
                if self.tokens>=1:
                    self.tokens-=1
                    admitted=True
            if admitted:
                super().process_request(request,client_address)
                handed_off=True
                return
            self.shutdown_request(request)
        except BaseException:
            self.shutdown_request(request)
            raise
        finally:
            if not handed_off:
                self.slots.release()
    def process_request_thread(self,request,client_address):
        try:
            super().process_request_thread(request,client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(2)
        # Absolute deadline also defeats slow clients sending one byte per timeout.
        self.deadline=time.monotonic()+3
        def expire():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.deadline_timer=threading.Timer(3,expire)
        self.deadline_timer.daemon=True
        self.deadline_timer.start()
    def finish(self):
        try:
            super().finish()
        finally:
            self.deadline_timer.cancel()
    def log_message(self,*args):
        pass
    def do_POST(self):
        try:
            if self.path!="/v1/permit":
                self.send_error(404)
                return
            if self.headers.get("Transfer-Encoding") is not None or (hasattr(self.headers,"get_all") and len(self.headers.get_all("Content-Length",[]))!=1):
                self.send_error(400)
                return
            size=int(self.headers.get("Content-Length","0"))
            if not 1<=size<=4096:
                self.send_error(400)
                return
            raw_body=self.rfile.read(size)
            if len(raw_body)!=size or len(self.headers.get_all("Authorization",[]))!=1:
                self.send_error(400)
                return
            result=permit(json.loads(raw_body),self.headers.get("Authorization",""),clients())
            if result is None:
                self.send_error(403)
                return
            if time.monotonic()>=getattr(self,"deadline",float("inf")):
                self.close_connection=True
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
    with BoundedStopServer(("127.0.0.1",8765),Handler) as server:
        server.serve_forever()

if __name__=="__main__":
    raise SystemExit(main())
