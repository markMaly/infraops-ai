"""Fail-closed executor stop. The canonical stop cannot be bypassed by an override."""
def executor_stop_active():
    import os
    from pathlib import Path
    canonical="/run/infraops-executor/emergency-stop"
    configured=os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE",canonical)
    for name in {canonical,configured}:
        try:
            path=Path(name)
            if not path.is_absolute():
                return True
            path.lstat()
            return True
        except FileNotFoundError:
            continue
        except (OSError,ValueError):
            return True
    return False


def trusted_agent_database(path):
    """Validate a private live SQLite file, its parent and existing sidecars.
    The configured agent UID is an explicit trust boundary (default executor UID).
    Ancestors must not allow untrusted rename/replacement.
    """
    import os
    import stat
    import re
    from pathlib import Path
    raw_uid=os.environ.get("INFRAOPS_AGENT_DATABASE_UID",str(os.geteuid()))
    if not re.fullmatch(r"[0-9]{1,10}",raw_uid):
        return False
    uid=int(raw_uid)
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        return False
    for parent in path.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,uid,os.geteuid()):
            return False
        # A root-owned sticky shared directory cannot replace a private child
        # owned by the trusted agent or executor.
        if info.st_mode&0o022 and not (info.st_uid==0 and info.st_mode&stat.S_ISVTX and parent!=path.parent):
            return False
    for suffix in ("","-wal","-shm","-journal"):
        candidate=Path(str(path)+suffix)
        try:
            info=candidate.lstat()
        except FileNotFoundError:
            if not suffix:
                return False
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_mode&0o077:
            return False
    return True


def unified_agent_stop_active(database=None):
    """Read the durable UI stop setting directly; missing evidence denies writes.
    The agent and executor must share the same live database, not a copied snapshot.
    """
    import os
    import sqlite3
    import json
    from pathlib import Path
    from contextlib import closing
    try:
        path=Path(database if database is not None else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return True
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
        if not row:
            return True
        settings=json.loads(row[0])
        return not isinstance(settings,dict) or settings.get("emergency_stop") is not False
    except Exception:
        return True

def unified_executor_stop_active():
    return executor_stop_active() or unified_agent_stop_active()
