#!/usr/bin/env python3
"""Read-only local Prometheus health diagnostics. Never authorizes deployment."""
import argparse
import ipaddress
import json
import math
import time
import urllib.parse
import urllib.request

# Operators must explicitly bind each gate to a reviewed, target-specific query.
GATES=("agent","executor","mikrotik_core","mikrotik_switches","starlink","wan_5g",
       "dns1","dns2","grafana","prometheus","loki","alloy","cloudflare",
       "malachov","jira","ai_provider","incident_worker","ingestion_worker",
       "jira_worker","incident_queue")
MAX_BODY=262144


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def endpoint(url):
    p=urllib.parse.urlsplit(url)
    if p.scheme!="http" or p.username or p.password or p.query or p.fragment or p.path not in ("","/"):
        raise ValueError("Expected local Prometheus base URL")
    if not p.hostname or not ipaddress.ip_address(p.hostname).is_loopback:
        raise ValueError("Only numeric loopback addresses permitted")
    if p.port is None:
        raise ValueError("Explicit port required")
    return url.rstrip("/")


def query(base,expr,now):
    url=endpoint(base)+"/api/v1/query?"+urllib.parse.urlencode({"query":expr,"time":now})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(url,timeout=4) as response:
        raw=response.read(MAX_BODY+1)
    if len(raw)>MAX_BODY:
        raise ValueError("Response too large")
    obj=json.loads(raw)
    if obj.get("status")!="success" or obj.get("warnings") or obj["data"]["resultType"]!="vector":
        raise ValueError("Invalid query response")
    return obj["data"]["result"]


def evaluate(config,base,fetch=query,clock=time.time):
    endpoint(base)
    if not isinstance(config,dict) or not set(config)<=set(GATES):
        raise ValueError("Unknown gate")
    report={"scope":"prometheus_diagnostics","decision":"NO_GO",
            "release_authorized":False,"gates":{}}
    for gate in GATES:
        row=config.get(gate)
        if row is None:
            report["gates"][gate]={"status":"NOT_CONFIGURED"}
            continue
        try:
            if not isinstance(row,dict) or set(row)!={"query","expected_series"}:
                raise ValueError("Invalid gate configuration")
            expr,n=row["query"],row["expected_series"]
            if not isinstance(expr,str) or not 1<=len(expr)<=2048 or type(n)is not int or not 1<=n<=64:
                raise ValueError("Invalid query or cardinality")
            now=clock()
            values=fetch(base,expr,now)
            if not isinstance(values,list) or len(values)!=n:
                raise ValueError("Missing or unexpected series")
            identities=set()
            healthy=True
            for sample in values:
                metric=sample["metric"]
                if not isinstance(metric,dict):
                    raise ValueError("Invalid labels")
                ident=json.dumps(metric,sort_keys=True)
                if ident in identities:
                    raise ValueError("Duplicate series")
                identities.add(ident)
                stamp,value=map(float,sample["value"])
                if not math.isfinite(stamp) or not math.isfinite(value) or not now-120<=stamp<=now+5:
                    raise ValueError("Invalid sample")
                healthy=healthy and value==1
            report["gates"][gate]={"status":"PASS" if healthy else "FAIL","series":n}
        except Exception as exc:
            report["gates"][gate]={"status":"UNVERIFIED","error_type":type(exc).__name__}
    report["diagnostic_status"]="PASS" if all(r["status"]=="PASS" for r in report["gates"].values()) else "FAIL"
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prometheus",default="http://127.0.0.1:9090")
    parser.add_argument("--config",required=True)
    args=parser.parse_args()
    with open(args.config,"rb") as f:
        raw=f.read(65537)
    if len(raw)>65536:
        parser.error("Configuration too large")
    report=evaluate(json.loads(raw),args.prometheus)
    print(json.dumps(report,indent=2))
    return 0 if report["diagnostic_status"]=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
