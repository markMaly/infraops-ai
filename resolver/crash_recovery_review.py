"""Read-only crash inventory; never replays, releases, or closes an incident.

A snapshot is diagnostic only. External executor ledgers and physical state
must be reconciled separately before any release.
"""
import sqlite3

# Fixed queries and categories; never emit payloads, identifiers or credentials.
QUERIES={
    "ordinary_reservations":("recovery_reservations","SELECT COUNT(*) FROM recovery_reservations"),
    "multi_gate":("recovery_multi_gate","SELECT COUNT(*) FROM recovery_multi_gate"),
    "cross_site":("cross_site_coordination_claims","SELECT COUNT(*) FROM cross_site_coordination_claims"),
    "dns":("dns_recovery_reservation","SELECT COUNT(*) FROM dns_recovery_reservation"),
    "poe":("poe_execution_claims","SELECT COUNT(*) FROM poe_execution_claims WHERE state IS NULL OR state NOT IN ('verified','blocked')"),
    "port":("port_execution_claims","SELECT COUNT(*) FROM port_execution_claims WHERE state IS NULL OR state NOT IN ('verified','blocked')"),
    "forward":("recovery_sequences","SELECT COUNT(*) FROM recovery_sequences WHERE state IS NULL OR state NOT IN ('completed','blocked','degraded')"),
    "incident_stages":("resolver_cases","SELECT COUNT(*) FROM resolver_cases WHERE phase IN ('analysis_running','planning_running','review_running','dispatching')"),
    "jira_delivery":("jira_delivery","SELECT COUNT(*) FROM jira_delivery WHERE state IS NULL OR state IN ('claimed','uncertain','read_retry')"),
    "jira_closure":("jira_closure","SELECT COUNT(*) FROM jira_closure WHERE state IS NULL OR state IN ('claimed','uncertain','read_retry')"),
    "jira_reopen":("jira_reopen","SELECT COUNT(*) FROM jira_reopen WHERE state IS NULL OR state IN ('claimed','uncertain','read_retry')"),
}

def review(db):
    result={"status":"UNVERIFIED","counts":{},"not_present":[],
            "replay_authorized":False,"release_authorized":False,
            "production_authorized":False,"external_ledgers_verified":False}
    try:
        # Use the caller's existing transaction; no implicit commit.
        if not db.in_transaction:
            return result
        objects={name.lower():kind for name,kind in db.execute("SELECT name,type FROM sqlite_master")}
        for label,(table,sql) in QUERIES.items():
            if table not in objects:
                result["not_present"].append(label)
                continue
            if objects[table]!="table":
                return result
            result["counts"][label]=db.execute(sql).fetchone()[0]
        if "resolver_cases" in objects and "recovery_reservations" in objects:
            result["counts"]["orphaned_reservations"]=db.execute("""SELECT COUNT(*)
                FROM recovery_reservations r LEFT JOIN resolver_cases c
                ON c.id=r.incident AND c.generation=r.generation WHERE c.id IS NULL""").fetchone()[0]
        from .executor_guard import forward_recovery_quarantine
        if forward_recovery_quarantine(db):
            result["counts"]["forward_quarantine"]=1
        else:
            result["counts"]["forward_quarantine"]=0
        if "resolver_cases" not in objects or "recovery_reservations" not in objects:
            return result
        result["status"]="REVIEW_REQUIRED" if any(result["counts"].values()) else "NO_LOCAL_PENDING_OBSERVED"
    except (sqlite3.Error,ValueError,TypeError):
        pass
    return result
