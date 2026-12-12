"""Local DNS admission fence. Not a remote or distributed write fence."""
import math
import re


def issue(db,role,dispatch,now):
    if not db.in_transaction or role not in ("dns1","dns2") or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid fence request")
    if type(now) not in (int,float) or not math.isfinite(now):
        raise ValueError("Invalid fence timestamp")
    if db.execute("SELECT role,dispatch,state FROM dns_recovery_reservation WHERE slot=1").fetchall()!=[(role,dispatch,"claimed")]:
        raise ValueError("Reservation not owned")
    db.execute("""CREATE TABLE IF NOT EXISTS dns_recovery_fences (
        token INTEGER PRIMARY KEY AUTOINCREMENT, dispatch TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL, issued REAL NOT NULL)""")
    cursor=db.execute("INSERT INTO dns_recovery_fences(dispatch,role,issued) VALUES (?,?,?)",(dispatch,role,now))
    return cursor.lastrowid


def owns(db,role,dispatch,token):
    try:
        if type(token) is not int or token<=0:
            return False
        if db.execute("SELECT role,dispatch,state FROM dns_recovery_reservation WHERE slot=1").fetchall()!=[(role,dispatch,"claimed")]:
            return False
        if db.execute("SELECT role,dispatch FROM dns_recovery_fences WHERE token=?",(token,)).fetchall()!=[(role,dispatch)]:
            return False
        if db.execute("SELECT MAX(token) FROM dns_recovery_fences").fetchone()!=(token,):
            return False
        return db.execute("SELECT state FROM dns_recovery_attempts WHERE role=? AND dispatch=?",(role,dispatch)).fetchall()==[("executing",)]
    except Exception:
        return False
