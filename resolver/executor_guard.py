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
        if not path.is_absolute() or path.resolve()!=path or not path.is_file():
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
