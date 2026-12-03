"""Deterministic routing policy, not a model's self-assessed confidence."""
def adaptive_route(mode,stage,supported,known,local_configured,cloud_configured):
    if mode not in ("local_first","local_only","cloud_first","hybrid") or stage not in ("analysis","resolution","verification"):
        raise ValueError("Invalid routing policy")
    if mode=="local_only":
        order,reason=["local"],"local_only"
    elif mode=="cloud_first":
        order,reason=["cloud","local"],"explicit_cloud_first"
    elif mode=="hybrid" and stage!="verification" and not supported and not known:
        order,reason=["cloud","local"],"unclassified_incident"
    else:
        order,reason=["local","cloud"],"local_evidence_preferred"
    available={"local":local_configured,"cloud":cloud_configured}
    return {"backends":[name for name in order if available[name]],"reason":reason}

def adaptive_report_valid(report):
    return isinstance(report,str) and 12<=len(report.strip())<=24000 and not report.strip().startswith("Diagnostika nedokončená:")
