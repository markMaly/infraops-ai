"""Conservative admission for isolated DNS and MikroTik candidates.

Call inside the same BEGIN IMMEDIATE transaction as claim insertion.
No authority across different databases or external administrators.
"""


def conflict(db,kind):
    if kind not in ("dns","poe","port") or not db.in_transaction:
        return True
    try:
        from .executor_guard import forward_recovery_quarantine
        tables={}
        for name,objtype in db.execute("SELECT name,type FROM sqlite_master"):
            tables[name.lower()]=objtype
        required=("recovery_reservations","recovery_multi_gate",
                  "cross_site_coordination_claims","recovery_sequences",
                  "dns_recovery_reservation","poe_execution_claims","port_execution_claims")
        if any(name in tables and tables[name]!="table" for name in required):
            return True
        for name in ("recovery_reservations","recovery_multi_gate","cross_site_coordination_claims"):
            if name in tables and db.execute("SELECT 1 FROM "+name+" LIMIT 1").fetchone():
                return True
        if forward_recovery_quarantine(db):
            return True
        if kind!="dns" and "dns_recovery_reservation" in tables:
            if db.execute("SELECT 1 FROM dns_recovery_reservation LIMIT 1").fetchone():
                return True
        for candidate in ("poe","port"):
            name=candidate+"_execution_claims"
            if name in tables and kind in ("poe","port"):
                # SQLite MAX ignores NULL and may compare text instead of time.
                # A damaged history must not silently bypass a shared cooldown.
                if db.execute("SELECT 1 FROM "+name+" WHERE state='verified' AND (created IS NULL OR typeof(created) NOT IN ('integer','real') OR created<0 OR created>1.7976931348623157e308 OR device IS NULL OR typeof(device)<>'text' OR trim(device)='' OR port IS NULL OR typeof(port)<>'text' OR trim(port)='') LIMIT 1").fetchone():
                    return True
            if candidate!=kind and name in tables:
                if db.execute("SELECT 1 FROM "+name+" WHERE state IS NULL OR state NOT IN ('verified','blocked') LIMIT 1").fetchone():
                    return True
        return False
    except Exception:
        return True
