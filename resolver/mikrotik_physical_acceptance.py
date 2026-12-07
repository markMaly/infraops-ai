"""Short-lived operator attestation for MikroTik PoE/port physical writes.

Mirrors access-write-acceptance: no attestation ⇒ advisory only. Lab must mint
an acceptance file after isolated test + exclusive change window.
"""
import json
import math
import os
import stat
import time


def mikrotik_physical_write_accepted(contract, path, now=None):
    """True only with a valid, unexpired, root-owned acceptance file for contract."""
    try:
        now = time.time() if now is None else now
        import re
        if (not isinstance(contract, str) or not re.fullmatch(r"[a-f0-9]{64}", contract)
                or not isinstance(path, str) or not os.path.isabs(path)
                or type(now) not in (int, float) or not math.isfinite(now) or now < 0):
            return False
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "r") as stream:
            info = os.fstat(stream.fileno())
            # On Windows uid/mode checks differ; still require regular file + JSON contract.
            if not stat.S_ISREG(info.st_mode):
                return False
            if hasattr(os, "getuid") and (info.st_uid != 0 or info.st_mode & 0o077):
                return False
            raw = stream.read(4097)
        if len(raw) > 4096:
            return False
        a = json.loads(raw)
        return (
            isinstance(a, dict)
            and set(a)
            == {
                "contract_sha256",
                "accepted_at",
                "expires_at",
                "isolated_test_passed",
                "exclusive_change_window",
            }
            and a["contract_sha256"] == contract
            and a["isolated_test_passed"] is True
            and a["exclusive_change_window"] is True
            and all(type(a[k]) in (int, float) and math.isfinite(a[k]) for k in ("accepted_at", "expires_at"))
            and 0 <= a["accepted_at"] <= now < a["expires_at"] <= a["accepted_at"] + 900
        )
    except Exception:
        return False


def poe_write_contract(switch, port, endpoint):
    import hashlib

    payload = {"version": "poe-cycle-v1", "switch": switch, "port": port, "endpoint": endpoint}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def port_write_contract(device, interface):
    import hashlib

    payload = {"version": "port-bounce-v1", "device": device, "interface": interface}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def poe_write_accepted(switch, port, endpoint, path=None, now=None):
    path = path or os.environ.get("INFRAOPS_POE_WRITE_ACCEPTANCE", "/etc/infraops/poe-write-acceptance.json")
    return mikrotik_physical_write_accepted(poe_write_contract(switch, port, endpoint), path, now=now)


def port_write_accepted(device, interface, path=None, now=None):
    path = path or os.environ.get("INFRAOPS_PORT_WRITE_ACCEPTANCE", "/etc/infraops/port-write-acceptance.json")
    return mikrotik_physical_write_accepted(port_write_contract(device, interface), path, now=now)


def poe_cycle_command(identity, port, object_id):
    """Fixed RouterOS PoE cycle selector — identity/object check-and-set, no free-form CLI."""
    import re

    if (
        not isinstance(identity, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", identity)
        or not isinstance(port, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", port)
        or not isinstance(object_id, str)
        or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}", object_id)
    ):
        raise ValueError("Invalid fixed RouterOS PoE selector")
    return (
        ':if ([/system identity get name] != "' + identity + '") do={ :error "identity changed" }; '
        ':local p [/interface ethernet find where name="' + port + '"]; '
        ':if ([:len $p] != 1) do={ :error "not unique" }; '
        ':if ([:tostr $p] != "' + object_id + '") do={ :error "object changed" }; '
        ':if ([/interface ethernet get $p disabled] != false) do={ :error "port disabled" }; '
        ':if ([/interface ethernet poe get $p poe-out] != "auto-on") do={ :error "PoE mode changed" }; '
        '/interface ethernet poe set $p poe-out=off; :delay 3s; '
        ':if ([/interface ethernet poe get $p poe-out] != "off") do={ :error "PoE state changed" }; '
        '/interface ethernet poe set $p poe-out=auto-on; '
        ':if ([/interface ethernet poe get $p poe-out] != "auto-on") do={ :error "PoE restoration unverified" }'
    )


def port_bounce_command(identity, interface, object_id):
    """Fixed RouterOS access/standby bounce — never used for uplink/management roles."""
    import re

    if (
        not isinstance(identity, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", identity)
        or not isinstance(interface, str)
        or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", interface)
        or not isinstance(object_id, str)
        or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}", object_id)
    ):
        raise ValueError("Invalid fixed RouterOS port selector")
    return (
        ':if ([/system identity get name] != "' + identity + '") do={ :error "identity changed" }; '
        ':local p [/interface ethernet find where name="' + interface + '"]; '
        ':if ([:len $p] != 1) do={ :error "not unique" }; '
        ':if ([:tostr $p] != "' + object_id + '") do={ :error "object changed" }; '
        ':if ([/interface ethernet get $p disabled] != false) do={ :error "port already disabled" }; '
        '/interface ethernet set $p disabled=yes; :delay 2s; '
        ':if ([/interface ethernet get $p disabled] != true) do={ :error "state changed" }; '
        '/interface ethernet set $p disabled=no; '
        ':if ([/interface ethernet get $p disabled] != false) do={ :error "restoration unverified" }'
    )


def mikrotik_poe_cycle_dispatch(q):
    """Fail-closed PoE cycle RPC until lab-wired access-repair style path exists."""
    if not isinstance(q, dict) or q.get("_ui") != "full_auto_poe_cycle":
        raise ValueError("Invalid PoE cycle request")
    return {"status": "blocked", "reason": "poe_executor_lab_acceptance_required", "authority": "none"}


def mikrotik_port_bounce_dispatch(q):
    """Fail-closed port bounce RPC until lab-wired access-repair style path exists."""
    if not isinstance(q, dict) or q.get("_ui") != "full_auto_port_bounce":
        raise ValueError("Invalid port bounce request")
    return {"status": "blocked", "reason": "port_executor_lab_acceptance_required", "authority": "none"}
