"""Typed operator-config overlay: UI-editable flags/enrollments with smart derive.

Process environment remains bootstrap/break-glass. Overlay values take precedence
for catalogued keys only. Secrets are write-only (never returned in GET).
"""
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_FORBIDDEN = frozenset((
    "INFRAOPS_CREDENTIAL_KEY",
    "INFRAOPS_INTEGRATION_ADMIN_TOKEN",
))
_INJECT_SUFFIX = "_TEST_INJECT"

# Catalog: key → metadata. Only these keys are UI-writable.
OPERATOR_CONFIG_CATALOG = {
    # Feature flags
    "INFRAOPS_FORWARD_RECOVERY_ENABLED": {"group": "flags", "type": "flag", "label": "Forward recovery"},
    "INFRAOPS_CONTINUOUS_INSPECTION_ENABLED": {"group": "flags", "type": "flag", "label": "Continuous inspection"},
    "INFRAOPS_MIKROTIK_POE_ENABLED": {"group": "flags", "type": "flag", "label": "MikroTik PoE recovery"},
    "INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED": {"group": "flags", "type": "flag", "label": "MikroTik port recovery"},
    "INFRAOPS_REMOTE_SITE_AGENT_ENABLED": {"group": "flags", "type": "flag", "label": "Remote site agent"},
    "INFRAOPS_JIRA_ENABLED": {"group": "flags", "type": "flag", "label": "Jira integration"},
    "INFRAOPS_JIRA_OPEN_ON_FIRING": {"group": "flags", "type": "flag", "label": "Jira early-open on firing"},
    "INFRAOPS_REQUIRE_DEVICE_FENCING": {"group": "flags", "type": "flag", "label": "Require device fencing", "restart_required": True, "read_only": True},
    "INFRAOPS_ADAPTIVE_RECOVERY_MODE": {"group": "flags", "type": "string", "label": "Adaptive recovery mode (DISABLED/SHADOW/ENFORCED)"},
    "INFRAOPS_JIRA_HISTORY_SYNC": {"group": "flags", "type": "flag", "label": "Jira historical knowledge sync (read-only)"},
    "INFRAOPS_JIRA_HISTORY_DESCRIPTIONS": {"group": "flags", "type": "flag", "label": "Index Jira descriptions"},
    "INFRAOPS_JIRA_HISTORY_COMMENTS": {"group": "flags", "type": "flag", "label": "Index Jira comments"},
    # Enrollments (JSON)
    "INFRAOPS_FORWARD_RECOVERY_BINDINGS": {"group": "forward", "type": "json", "label": "Forward recovery bindings", "validator": "forward_bindings"},
    "INFRAOPS_SERVICE_RECOVERY_ENROLLMENT": {"group": "dns", "type": "json", "label": "DNS/service recovery enrollment", "validator": "service_recovery"},
    "INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT": {"group": "inspection", "type": "json", "label": "Continuous inspection enrollment", "validator": "continuous_inspection"},
    "INFRAOPS_MIKROTIK_POE_ENROLLMENT": {"group": "poe", "type": "json", "label": "PoE enrollment", "validator": "poe"},
    "INFRAOPS_MIKROTIK_PORT_RECOVERY_ENROLLMENT": {"group": "port", "type": "json", "label": "Port recovery enrollment", "validator": "port"},
    "INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT": {"group": "remote", "type": "json", "label": "Remote site agent enrollment", "validator": "remote_site"},
    # Strings
    "INFRAOPS_JIRA_URL": {"group": "jira", "type": "string", "label": "Jira URL"},
    "INFRAOPS_JIRA_PROJECT": {"group": "jira", "type": "string", "label": "Jira project key"},
    "INFRAOPS_JIRA_PROFILE": {"group": "jira", "type": "string", "label": "Jira credential profile device id"},
    # Secrets (write-only)
    "INFRAOPS_REMOTE_SITE_AGENT_TRANSPORT_SECRET": {"group": "secrets", "type": "secret", "label": "Remote site transport secret"},
}

_PRESETS = {
    "poe": {"max_attempts": 2, "cooldown_seconds": 300, "physical_acceptance": False},
    "port": {"expected_enabled": True, "role": "access", "physical_acceptance": False},
    "remote": {"write_authority_enrolled": False},
    "inspection": {"criticality": "normal", "interval_seconds": 300, "site": "bernolakovo"},
}


def _db_path():
    """Resolve Operator Config SQLite without flatten ``globals()`` dependency.

    Order: explicit Operator Config DB → stop/history DB (prod) → INFRAOPS_DB →
    local ``agent.sqlite``. Never reads flattened ``DB`` globals.
    """
    for candidate in (
        os.environ.get("INFRAOPS_OPERATOR_CONFIG_DB"),
        os.environ.get("INFRAOPS_AGENT_STOP_DATABASE"),
        os.environ.get("INFRAOPS_DB"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return "agent.sqlite"


def _production_trust_required() -> bool:
    if (os.environ.get("INFRAOPS_REQUIRE_TRUSTED_OPERATOR_DB") or "").strip() == "1":
        return True
    markers = frozenset(("production", "prod"))
    return any(
        (os.environ.get(name) or "").strip().lower() in markers
        for name in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV")
    )


def _operator_config_connect(database=None):
    path = database or _db_path()
    # Production / remount: refuse untrusted absolute DB paths (UID/mode contract).
    # Flatten-safe: avoid package-relative imports here (Exact strip is top-level only).
    if _production_trust_required() and isinstance(path, str) and path.startswith("/"):
        from pathlib import Path as _Path

        trusted_fn = None
        try:
            trusted_fn = __import__("importlib").import_module(
                "resolver.executor_guard"
            ).trusted_agent_database
        except Exception:
            # Exact flattened agent: single-def security helper already embedded.
            trusted_fn = globals().get("trusted_agent_database")
        if not callable(trusted_fn) or not trusted_fn(_Path(path)):
            raise RuntimeError("operator_config_database_untrusted")
    conn = sqlite3.connect(path, timeout=30)
    try:
        conn.execute("PRAGMA busy_timeout=30000")
    except sqlite3.Error:
        pass
    return conn


def _ensure(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS operator_config (
            key TEXT PRIMARY KEY, value TEXT NOT NULL, updated REAL NOT NULL, source TEXT NOT NULL)"""
    )


def _operator_secret_cipher():
    from cryptography.fernet import Fernet
    key = os.environ.get("INFRAOPS_CREDENTIAL_KEY")
    if not key:
        raise RuntimeError("Credential encryption key not configured")
    return Fernet(key.encode("ascii"))


def _operator_secret_encode(name, value):
    payload = json.dumps({"key":name,"value":value},separators=(",",":")).encode()
    return "fernet:v1:" + _operator_secret_cipher().encrypt(payload).decode("ascii")


def _operator_secret_decode(name, value):
    if not value.startswith("fernet:v1:"):
        raise RuntimeError("Legacy plaintext secret requires replacement")
    try:
        payload = json.loads(_operator_secret_cipher().decrypt(value[len("fernet:v1:"):].encode("ascii")))
        if payload["key"] != name or not isinstance(payload["value"],str):
            raise ValueError("Secret identity mismatch")
        return payload["value"]
    except Exception as exc:
        raise RuntimeError("Operator secret unavailable") from exc


def operator_config_overlay_get(name, database=None):
    """Return overlay string for a catalogued key, or None."""
    if not isinstance(name, str) or name not in OPERATOR_CONFIG_CATALOG:
        return None
    if name in _FORBIDDEN or name.endswith(_INJECT_SUFFIX) or OPERATOR_CONFIG_CATALOG[name].get("read_only"):

        return None
    try:
        with closing(_operator_config_connect(database)) as db:
            _ensure(db)
            row = db.execute("SELECT value FROM operator_config WHERE key=?", (name,)).fetchone()
        if row and OPERATOR_CONFIG_CATALOG[name]["type"] == "secret":
            return _operator_secret_decode(name,row[0])
        return row[0] if row else None
    except sqlite3.Error as exc:
        raise RuntimeError("Operator configuration unavailable") from exc


def operator_config_effective_raw(name, database=None):
    overlay = operator_config_overlay_get(name, database=database)
    if overlay is not None:
        return overlay
    return os.environ.get(name)


def operator_config_effective_flag(name, database=None):
    return operator_config_effective_raw(name, database=database) == "1"


def operator_config_effective_json(name, default="null", database=None):
    raw = operator_config_effective_raw(name, database=database)
    if raw is None or raw == "":
        return json.loads(default) if isinstance(default, str) else default
    return json.loads(raw)


def _validate_value(key, value):
    meta = OPERATOR_CONFIG_CATALOG[key]
    kind = meta["type"]
    if meta.get("read_only"):
        raise ValueError("Deployment-managed configuration")
    if kind == "flag":
        if value is True or value == 1 or value == "1":
            return "1"
        if value is False or value == 0 or value == "0" or value == "":
            return "0"
        raise ValueError("Invalid flag")
    if kind == "secret":
        if value is None or value == "":
            return ""
        if not isinstance(value, str) or not 8 <= len(value) <= 512:
            raise ValueError("Invalid secret")
        return value
    if kind == "string":
        if value is None:
            return ""
        if not isinstance(value, str) or len(value) > 512:
            raise ValueError("Invalid string")
        return value.strip()
    if kind == "json":
        if isinstance(value, str):
            parsed = json.loads(value) if value else None
        else:
            parsed = value
        validator = meta.get("validator")
        if validator:
            parsed = _run_validator(validator, parsed)
        return json.dumps(parsed, sort_keys=True, separators=(",", ":"), allow_nan=False)
    raise ValueError("Unsupported type")


def _run_validator(name, parsed):
    if name == "continuous_inspection":
        from .continuous_inspection import continuous_inspection_enrollment
        return continuous_inspection_enrollment(parsed)
    if name == "poe":
        from .mikrotik_poe_recovery import mikrotik_poe_enrollment
        return mikrotik_poe_enrollment(parsed)
    if name == "port":
        from .mikrotik_port_recovery import mikrotik_port_recovery_enrollment
        return mikrotik_port_recovery_enrollment(parsed)
    if name == "remote_site":
        from .remote_site_agent import remote_site_agent_enrollment
        return remote_site_agent_enrollment(parsed)
    if name == "service_recovery":
        from .service_recovery import service_recovery_enrollment
        enrolled = service_recovery_enrollment(parsed)
        return [enrolled[k] for k in sorted(enrolled)]
    if name == "forward_bindings":
        return _validate_forward_bindings(parsed)
    raise ValueError("Unknown validator")


def _validate_forward_bindings(parsed):
    from .recovery_scenarios import recovery_scenario

    if not isinstance(parsed, dict) or len(parsed) > 64:
        raise ValueError("Invalid forward bindings")
    out = {}
    for fingerprint, binding in parsed.items():
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            raise ValueError("Invalid fingerprint")
        if not isinstance(binding, dict):
            raise ValueError("Invalid binding")
        scenario = binding.get("scenario")
        contract = binding.get("contract_sha256")
        targets = binding.get("targets")
        if not isinstance(scenario, str):
            raise ValueError("Invalid scenario")
        expected = recovery_scenario(scenario)["contract_sha256"]
        if contract is None or contract == "":
            contract = expected
        if contract != expected:
            raise ValueError("contract_sha256 mismatch for scenario")
        if not isinstance(targets,dict) or set(targets)!={s["target"] for s in recovery_scenario(scenario)["steps"]} or any(not isinstance(v,str) or not v for v in targets.values()) or len(set(targets.values()))!=len(targets):
            raise ValueError("Invalid or duplicate targets")
        out[fingerprint] = {"scenario": scenario, "contract_sha256": contract, "targets": targets}
    return out


def operator_config_derive(kind, payload):
    """Smart fill helpers: first value in → dependents out."""
    if kind == "scenario_contract":
        from .recovery_scenarios import recovery_scenario
        name = payload.get("scenario") if isinstance(payload, dict) else None
        scenario = recovery_scenario(name)
        return {
            "scenario": name,
            "contract_sha256": scenario["contract_sha256"],
            "steps": [s["target"] for s in scenario["steps"]],
            "peer_selection": scenario.get("peer_selection") is True,
        }
    if kind == "inspection_max_poll":
        interval = payload.get("interval_seconds") if isinstance(payload, dict) else None
        if type(interval) is not int or not 30 <= interval <= 86400:
            raise ValueError("Invalid interval_seconds")
        return {"interval_seconds": interval, "max_poll_per_hour": max(1, math.ceil(3600 / interval))}
    if kind == "poe_defaults":
        base = dict(_PRESETS["poe"])
        if isinstance(payload, dict):
            for k in ("switch", "port", "endpoint", "redundant_group"):
                if k in payload:
                    base[k] = payload[k]
        from .mikrotik_poe_recovery import mikrotik_poe_enrollment
        return mikrotik_poe_enrollment([base])[0]
    if kind == "port_defaults":
        base = dict(_PRESETS["port"])
        if isinstance(payload, dict):
            for k in ("instance", "device", "interface", "role", "expected_enabled"):
                if k in payload:
                    base[k] = payload[k]
        if "instance" not in base and "device" in base and "interface" in base:
            base["instance"] = base["device"] + ":" + base["interface"]
        from .mikrotik_port_recovery import mikrotik_port_recovery_enrollment
        return mikrotik_port_recovery_enrollment([base])[0]
    if kind == "remote_defaults":
        base = dict(_PRESETS["remote"])
        if isinstance(payload, dict):
            for k in ("agent_id", "site_id"):
                if k in payload:
                    base[k] = payload[k]
        from .remote_site_agent import remote_site_agent_enrollment
        return remote_site_agent_enrollment([base])[0]
    if kind == "dns_peer_clone":
        # First DNS peer → suggest second with flipped identity.
        if not isinstance(payload, dict):
            raise ValueError("Invalid dns peer")
        first = dict(payload)
        peer = dict(first)
        inst = str(first.get("instance") or "")
        if inst.endswith("1"):
            peer["instance"] = inst[:-1] + "2"
        elif inst.endswith("2"):
            peer["instance"] = inst[:-1] + "1"
        else:
            peer["instance"] = inst + "-peer"
        device = str(first.get("device") or "")
        if device.endswith("1"):
            peer["device"] = device[:-1] + "2"
        elif device.endswith("2"):
            peer["device"] = device[:-1] + "1"
        else:
            peer["device"] = device + "-peer"
        return peer
    if kind == "dns_v2_migration_preview":
        from .recovery_scenarios import recovery_scenario
        bindings=_validate_forward_bindings(payload)
        changed=[]
        for fingerprint,binding in bindings.items():
            if binding["scenario"]=="dns-redundancy-v1":
                binding["scenario"]="dns-redundancy-v2"
                binding["contract_sha256"]=recovery_scenario("dns-redundancy-v2")["contract_sha256"]
                changed.append(fingerprint)
        return {"bindings":bindings,"changed":sorted(changed),"requires_emergency_stop":True,"authority":"none"}
    if kind == "forward_from_dns":
        from .recovery_scenarios import recovery_scenario
        scenario = "dns-redundancy-v2"
        contract = recovery_scenario(scenario)["contract_sha256"]
        fingerprint = payload.get("fingerprint") if isinstance(payload, dict) else None
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            raise ValueError("Invalid fingerprint")
        return {
            fingerprint: {
                "scenario": scenario,
                "contract_sha256": contract,
                "targets": {"dns1": "dns1", "dns2": "dns2"},
            }
        }
    raise ValueError("Unknown derive kind")


def operator_config_snapshot(database=None):
    """Redacted catalog view for UI."""
    groups = {}
    for key, meta in OPERATOR_CONFIG_CATALOG.items():
        group = meta["group"]
        groups.setdefault(group, [])
        # Secret metadata must remain accessible for replacing a legacy or
        # undecryptable value without returning its contents.
        if meta["type"] == "secret":
            with closing(_operator_config_connect(database)) as db:
                _ensure(db)
                row = db.execute("SELECT value FROM operator_config WHERE key=?",(key,)).fetchone()
            entry = {"key":key,"label":meta["label"],"type":"secret","source":"overlay" if row else "env" if os.environ.get(key) else "unset","value":None,"configured":False}
            try:
                entry["configured"] = bool(_operator_secret_decode(key,row[0]) if row else os.environ.get(key))
            except RuntimeError:
                entry["invalid"] = True
                entry["replacement_required"] = True
            groups[group].append(entry)
            continue
        entry = {
            "key": key,
            "label": meta["label"],
            "type": meta["type"],
            "read_only": meta.get("read_only", False),
            "source": "overlay" if operator_config_overlay_get(key, database=database) is not None else (
                "env" if os.environ.get(key) not in (None, "") else "unset"
            ),
        }
        if meta["type"] == "secret":
            raw = operator_config_effective_raw(key, database=database)
            entry["configured"] = bool(raw)
            entry["value"] = None
        elif meta["type"] == "flag":
            entry["value"] = operator_config_effective_flag(key, database=database)
        elif meta["type"] == "json":
            try:
                entry["value"] = operator_config_effective_json(key, "null", database=database)
            except Exception:
                entry["value"] = None
                entry["invalid"] = True
        else:
            entry["value"] = operator_config_effective_raw(key, database=database) or ""
        groups[group].append(entry)
    return {
        "groups": groups,
        "presets": _PRESETS,
        "scenarios": ["dns-redundancy-v2", "dns-redundancy-v1", "monitoring-recovery-v1"],
        "authority": "none",
        "writes_require_restart": False,
        "executor_fencing_managed_by_deployment": True,
    }


def operator_config_save(database, values, *, clear_keys=None):
    if not isinstance(values, dict) or len(values) > 64:
        raise ValueError("Invalid values")
    clear_keys = clear_keys if isinstance(clear_keys, list) else []
    now = time.time()
    with closing(_operator_config_connect(database)) as db, db:
        _ensure(db)
        db.execute("BEGIN IMMEDIATE")
        protected={"INFRAOPS_FORWARD_RECOVERY_BINDINGS","INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"}
        if protected.intersection(set(values)|set(clear_keys)):
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "resolver_cases" in tables:
                # The binding is part of the durable sequence ID. Never rotate
                # it while an incident can still execute or finalize.
                if db.execute("SELECT 1 FROM resolver_cases WHERE phase NOT IN ('resolved','escalated','observing') LIMIT 1").fetchone():
                    raise ValueError("Active recovery cases prevent binding changes")
                if "recovery_reservations" in tables and db.execute("SELECT 1 FROM recovery_reservations LIMIT 1").fetchone():
                    raise ValueError("Recovery reservations require reconciliation before binding changes")
                row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone() if "resolver_settings" in tables else None
                if not row or json.loads(row[0]).get("emergency_stop") is not True:
                    raise ValueError("Emergency Stop required before binding changes")
        for key in clear_keys:
            if key not in OPERATOR_CONFIG_CATALOG or key in _FORBIDDEN or OPERATOR_CONFIG_CATALOG[key].get("read_only"):
                raise ValueError("Forbidden clear key")
            db.execute("DELETE FROM operator_config WHERE key=?", (key,))
        for key, value in values.items():
            if key not in OPERATOR_CONFIG_CATALOG or key in _FORBIDDEN or OPERATOR_CONFIG_CATALOG[key].get("read_only"):
                raise ValueError("Forbidden key")
            if key.endswith(_INJECT_SUFFIX):
                raise ValueError("Test inject keys are not writable")
            encoded = _validate_value(key, value)
            if OPERATOR_CONFIG_CATALOG[key]["type"] == "secret" and encoded == "":
                db.execute("DELETE FROM operator_config WHERE key=?", (key,))
                continue
            if OPERATOR_CONFIG_CATALOG[key]["type"] == "secret":
                encoded = _operator_secret_encode(key,encoded)
            db.execute(
                "INSERT OR REPLACE INTO operator_config VALUES (?,?,?,?)",
                (key, encoded, now, "ui"),
            )
    return operator_config_snapshot(database)


def operator_config_request(database, body=None):
    """GET snapshot (body is None) or POST mutate/derive."""
    if body is None:
        return operator_config_snapshot(database)
    if not isinstance(body, dict):
        raise ValueError("Invalid request")
    action = body.get("action")
    if action == "derive":
        kind = body.get("kind")
        payload = body.get("input") if "input" in body else body.get("payload")
        return {"derived": operator_config_derive(kind, payload), "authority": "none"}
    if action == "save":
        return operator_config_save(database, body.get("values") or {}, clear_keys=body.get("clear") or [])
    if action == "preview":
        # Validate without persist.
        values = body.get("values") or {}
        encoded = {k: _validate_value(k, v) for k, v in values.items() if k in OPERATOR_CONFIG_CATALOG}
        return {"ok": True, "encoded_keys": sorted(encoded), "authority": "none"}
    raise ValueError("Unknown action")
