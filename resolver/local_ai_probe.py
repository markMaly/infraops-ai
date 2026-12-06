"""Read-only local backend capability check; no incident data or inference."""
import json
import urllib.request
from urllib.parse import urlsplit
import time

def local_ai_probe(endpoint,model,opener=None):
    if not endpoint or not model:
        return {"status":"not_configured"}
    try:
        url=urlsplit(endpoint)
        if url.scheme not in ("http","https") or not url.hostname or url.username or url.password or url.query or url.fragment:
            return {"status":"invalid_endpoint"}
        _=url.port
    except (ValueError,TypeError,AttributeError):
        return {"status":"invalid_endpoint"}
    class ProbeNoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    if opener is None:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),ProbeNoRedirect())
    started=time.monotonic()
    try:
        req=urllib.request.Request(endpoint.rstrip("/")+"/models",headers={"Accept":"application/json"})
        with opener.open(req,timeout=5) as response:
            raw=response.read(1048577)
        if len(raw)>1048576:
            raise ValueError("Oversized response")
        data=json.loads(raw)
        rows=data.get("data")
        if not isinstance(rows,list):
            raise ValueError("Invalid model list")
        found=any(isinstance(row,dict) and row.get("id")==model for row in rows)
        return {"status":"model_available" if found else "model_not_found","latency_ms":round((time.monotonic()-started)*1000)}
    except Exception as exc:
        return {"status":"unavailable","error_type":type(exc).__name__}
