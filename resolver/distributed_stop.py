"""Fail-closed remote authorization lease over a pinned HTTPS endpoint.

A fresh challenge prevents replay of cached allow responses. No network request
is made without private operator enrollment. Local stop markers remain mandatory.
"""
import json
import os
import re
import secrets
import ssl
import stat
import urllib.request
import urllib.parse
import time

LEASE_CONFIG="/etc/infraops/stop-authority.json"

class StopNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def stop_authority_config(path=LEASE_CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"r") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
            raise ValueError("Private stop enrollment required")
        raw=f.read(4097)
        if len(raw)>4096:
            raise ValueError("Stop enrollment exceeds limit")
        c=json.loads(raw)
    if not isinstance(c,dict) or set(c)!={"origin","client","token"}:
        raise ValueError("Invalid stop enrollment")
    u=urllib.parse.urlsplit(c["origin"])
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.path not in ("","/") or u.query or u.fragment:
        raise ValueError("HTTPS authority required")
    if not isinstance(c["client"],str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",c["client"]) or not isinstance(c["token"],str) or not re.fullmatch(r"[a-f0-9]{64}",c["token"]):
        raise ValueError("Invalid client identity")
    return c

def stop_authority_request(c,nonce,scope):
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),StopNoRedirect(),urllib.request.HTTPSHandler(context=context))
    body=json.dumps({"client":c["client"],"nonce":nonce,"scope":scope}).encode()
    req=urllib.request.Request(c["origin"].rstrip("/")+"/v1/permit",data=body,headers={"Authorization":"Bearer "+c["token"],"Content-Type":"application/json","Cache-Control":"no-store"},method="POST")
    with opener.open(req,timeout=2) as r:
        raw=r.read(4097)
        if r.status!=200 or len(raw)>4096:
            raise ValueError("Authority unavailable")
    return json.loads(raw)

def distributed_stop_active(scope,loader=stop_authority_config,request=stop_authority_request,clock=time.monotonic):
    try:
        if scope not in ("plex","certificate","fibaro","wan","watchdog"):
            return True
        c=loader()
        nonce=secrets.token_hex(32)
        start=clock()
        result=request(c,nonce,scope)
        elapsed=clock()-start
        return not (0<=elapsed<=3 and isinstance(result,dict) and set(result)=={"client","nonce","scope","allow"} and result["client"]==c["client"] and result["nonce"]==nonce and result["scope"]==scope and result["allow"] is True)
    except Exception:
        return True
