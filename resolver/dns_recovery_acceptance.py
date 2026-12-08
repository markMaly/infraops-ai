"""Offline DNS recovery evidence review. Never releases reservations or replays writes."""
import hashlib
import json
import math
import re
from .dns_recovery_verification import review


def assess(db,role,dispatch):
    report={"decision":"NO_GO","production_authorized":False,"release_authorized":False,
            "replay_authorized":False,"evidence":"UNVERIFIED","reservation":"UNKNOWN",
            "host_fencing":"NOT_VERIFIED","transport_provenance":"NOT_VERIFIED",
            "live_acceptance":"NOT_VERIFIED","release_candidate":False}
    try:
        if role not in ("dns1","dns2") or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
            return report
        try:
            prior=db.execute(
                "SELECT verification_evidence,release_authority,evidence_ref FROM dns_operator_release WHERE dispatch=? AND role=?",
                (dispatch,role),
            ).fetchone()
        except Exception:
            prior=None
        if prior and isinstance(prior[0],str) and re.fullmatch(r"[a-f0-9]{64}",prior[0]):
            report.update(
                decision="OPERATOR_RELEASED",
                release_authorized=True,
                evidence="OPERATOR_RELEASED",
                evidence_sha256=prior[0],
                reservation="RELEASED",
            )
            return report
        reservations=db.execute("SELECT role,dispatch,created,state FROM dns_recovery_reservation").fetchall()
        if len(reservations)!=1 or reservations[0][:2]!=(role,dispatch):
            return report
        _,_,created,state=reservations[0]
        if state not in ("claimed","uncertain"):
            return report
        report["reservation"]="RETAINED"
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='dns_recovery_attempts'").fetchone():
            report["evidence"]="CLAIM_ONLY"
            return report
        attempts=db.execute("SELECT started,state FROM dns_recovery_attempts WHERE dispatch=? AND role=?",(dispatch,role)).fetchall()
        if not attempts:
            report["evidence"]="CLAIM_ONLY"
            return report
        if len(attempts)!=1:
            return report
        started,attempt_state=attempts[0]
        if attempt_state in ("executing","uncertain"):
            report["evidence"]="INTERRUPTED_OR_AMBIGUOUS"
            return report
        if attempt_state!="verified_reserved" or state!="claimed":
            return report
        rows=db.execute("SELECT role,token,started,verified_at,evidence FROM dns_recovery_verification WHERE dispatch=?",(dispatch,)).fetchall()
        if len(rows)!=1:
            return report
        owner,token,recorded_start,finished,raw=rows[0]
        if owner!=role or recorded_start!=started or type(token) is not int or token<=0:
            return report
        if any(type(t) not in (int,float) or not math.isfinite(t) for t in (created,started,finished)) or not created<=started<finished:
            return report
        if db.execute("SELECT role,dispatch,issued FROM dns_recovery_fences WHERE token=?",(token,)).fetchall()!=[(role,dispatch,started)] or db.execute("SELECT MAX(token) FROM dns_recovery_fences").fetchone()!=(token,):
            return report
        if not isinstance(raw,str) or len(raw)>262144:
            return report
        payload=json.loads(raw)
        if not isinstance(payload,dict) or set(payload)!={"enrollment","baseline","samples"}:
            return report
        checked=review(payload["enrollment"],payload["baseline"],payload["samples"],started=started,now=finished)
        if checked["status"]!="CONSISTENT_UNAUTHENTICATED":
            return report
        digest=hashlib.sha256(raw.encode()).hexdigest()
        report.update(evidence=checked["status"],samples=checked["samples"],
                      evidence_sha256=digest,release_candidate=True)
        # Authorized release is recorded separately; never auto-authorize here.
    except Exception:
        pass
    return report
