"""Executor-side stop for all decision calls; automatic paths must use the same boundary.
The stop file is administered locally by the executor owner, not by model output.
"""
def executor_stop_active():
    import os
    from pathlib import Path
    path=Path(os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE","/run/infraops-executor/emergency-stop"))
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True

