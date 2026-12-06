"""Read-only, fixed-origin monitoring probes independent of Prometheus scraping.

A direct readiness endpoint demonstrates application availability, not ingestion
or end-to-end observability. This evidence is advisory and never write authority.
"""
import json
import time
import urllib.request
import urllib.error

MONITORING_DIRECT_ENDPOINTS={
    "prometheus":("http://prometheus:9090/-/ready","Prometheus Server is Ready."),
    "loki":("http://loki:3100/ready","ready"),
    "alloy":("http://alloy:12345/-/ready","Alloy is ready."),
    "grafana":("http://grafana:3000/api/health",None),
}

def monitoring_direct_health(service,opener=None,clock=time.time):
    if not isinstance(service,str) or service not in MONITORING_DIRECT_ENDPOINTS:
        return {"status":"unknown","authority":"none"}
    url,expected=MONITORING_DIRECT_ENDPOINTS[service]
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    if opener is None:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:
        req=urllib.request.Request(url,method="GET",headers={"Accept":"application/json, text/plain","Cache-Control":"no-cache"})
        with opener.open(req,timeout=3) as response:
            if response.geturl()!=url:
                raise ValueError("Unexpected response origin")
            raw=response.read(4097)
            if response.status!=200 or len(raw)>4096:
                raise ValueError("Unexpected readiness response")
        if expected is None:
            data=json.loads(raw)
            healthy=isinstance(data,dict) and data.get("database")=="ok"
        else:
            healthy=raw.decode("utf-8").strip()==expected
        return {"status":"healthy" if healthy else "unknown","sample_time":clock(),"source":"direct_readiness","authority":"none"}
    except urllib.error.HTTPError as error:
        # Only an explicit unavailable response from the configured endpoint
        # establishes negative readiness; auth errors/redirects do not.
        status="unhealthy" if error.code==503 and error.geturl()==url else "unknown"
        return {"status":status,"sample_time":clock(),"source":"direct_readiness","authority":"none"}
    except (urllib.error.URLError,ConnectionRefusedError) as error:
        # Only a definite TCP refusal is negative availability evidence.
        # DNS failure, TLS errors and timeouts remain unknown.
        reason=error.reason if isinstance(error,urllib.error.URLError) else error
        if service=="prometheus" and isinstance(reason,ConnectionRefusedError):
            return {"status":"unhealthy","sample_time":clock(),"source":"direct_readiness","authority":"none"}
        return {"status":"unknown","authority":"none"}
    except Exception:
        return {"status":"unknown","authority":"none"}
