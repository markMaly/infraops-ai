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
