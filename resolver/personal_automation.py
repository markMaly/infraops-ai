"""F125/F126/F129–F134: emergency DNS, power sequencing, automation, profiles, notifications, Shortcuts.

Notification automation never grants infrastructure execution authorization. Profiles never bypass Emergency Stop.
"""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

TYPED_ACTIONS = frozenset((
    "send_notification",
    "start_read_only_diagnostic",
    "create_incident",
    "create_jira_proposal",
    "generate_maintenance_recommendation",
    "request_approved_recovery",
))

PROFILES = frozenset((
    "normal_home",
    "gaming",
    "remote_work",
    "streaming",
    "vacation",
    "maintenance",
    "emergency",
))

NOTIFICATION_CLASSES = frozenset((
    "immediate_action",
    "important_nonurgent",
    "informational",
    "expected_maintenance",
    "duplicate_symptom",
    "resolved",
))

SHORTCUT_ACTIONS = frozenset((
    "show_infrastructure_status",
    "check_internet",
    "check_dns",
    "show_active_incidents",
    "show_pending_approvals",
    "jarvis_briefing",
))

POWER_ORDER = (
    "mikrotik_network",
    "starlink",
    "teltonika",
    "dns_raspberry_pis",
    "nuc",
    "qnap",
    "monitoring_stack",
    "fibaro",
    "ai_compute_server",
)


def emergency_dns_readiness(options):
    """F125: emergency DNS for simultaneous DNS1+DNS2 outage — no silent external redirect."""
    if not isinstance(options, dict):
        raise ValueError("Invalid emergency DNS options")
    if options.get("silent_external_redirect") is True:
        raise ValueError("Silent external DNS redirect is not allowed")
    enrolled = options.get("emergency_resolver_enrolled") is True
    accepted = options.get("fallback_policy_accepted") is True
    return {
        "independent_connectivity_checks": options.get("independent_checks") is True,
        "offline_recovery_manifests": options.get("offline_manifests") is True,
        "verified_management_paths": options.get("management_paths") is True,
        "emergency_resolver_enrolled": enrolled,
        "fallback_policy_accepted": accepted,
        "silent_external_redirect": False,
        "ready": enrolled and accepted and options.get("independent_checks") is True,
        "authority": "none",
        "automatic_write": False,
    }


def power_recovery_sequence(readiness, power_capacity_limited=False, ups_evidence=None):
    """F126: observe readiness before starting dependents; no assumed controllable power hardware."""
    if not isinstance(readiness, dict):
        raise ValueError("Invalid readiness map")
    ups_evidence = ups_evidence if isinstance(ups_evidence, dict) else {}
    sequence = []
    blocked = []
    for step in POWER_ORDER:
        state = readiness.get(step)
        if state is True:
            sequence.append({"step": step, "action": "observe_ready", "start_workload": False})
        elif state is False:
            blocked.append(step)
            sequence.append({"step": step, "action": "wait_for_readiness", "start_workload": False})
        else:
            sequence.append({"step": step, "action": "unknown_observe_only", "start_workload": False})
    return {
        "sequence": sequence,
        "blocked": blocked,
        "simultaneous_high_load_startup": False if power_capacity_limited else None,
        "assumes_controllable_power_hardware": False,
        "ups_evidence_from_enrolled_only": ups_evidence.get("enrolled") is True,
        "authority": "none",
        "automatic_write": False,
    }


def evaluate_automation_rule(rule, event, now=None, last_fired=None):
    """F129: event-driven automation — notify ≠ execute."""
    now = time.time() if now is None else now
    if not isinstance(rule, dict) or not isinstance(event, dict):
        raise ValueError("Invalid rule/event")
    required = {"rule_id", "trigger", "conditions", "actions", "cooldown_seconds"}
    if not required.issubset(rule):
        raise ValueError("Incomplete automation rule")
    rid = rule["rule_id"]
    if not isinstance(rid, str) or not _ID.fullmatch(rid):
        raise ValueError("Invalid rule_id")
    cooldown = rule["cooldown_seconds"]
    if type(cooldown) is not int or not 0 <= cooldown <= 86400:
        raise ValueError("Invalid cooldown")
    if event.get("type") != rule["trigger"]:
        return {"matched": False, "fired": False, "authority": "none", "execution_authorization": False}
    conditions = rule["conditions"]
    if not isinstance(conditions, dict):
        raise ValueError("Invalid automation conditions")
    for key, expected in conditions.items():
        if event.get(key) != expected:
            return {"matched": False, "fired": False, "authority": "none", "execution_authorization": False}
    if last_fired is not None and type(last_fired) in (int, float) and now - last_fired < cooldown:
        return {"matched": True, "fired": False, "suppressed": "cooldown", "authority": "none", "execution_authorization": False}
    actions = rule["actions"]
    if not isinstance(actions, list) or not actions or any(a not in TYPED_ACTIONS for a in actions):
        raise ValueError("Invalid actions")
    if "request_approved_recovery" in actions and rule.get("emergency_stop") is True:
        return {"matched": True, "fired": False, "suppressed": "emergency_stop", "authority": "none", "execution_authorization": False}
    return {
        "matched": True,
        "fired": True,
        "actions": list(actions),
        "notification_storm_prevented": True,
        "execution_authorization": False,
        "authority": "none",
        "automatic_write": False,
    }


def validate_automation_draft(draft):
    """F130: visual builder validation — typed actions only, no unrestricted shell."""
    if not isinstance(draft, dict):
        raise ValueError("Invalid draft")
    required = {"trigger", "conditions", "actions", "verification"}
    if not required.issubset(draft):
        raise ValueError("Incomplete draft")
    if draft.get("allow_shell") is True or draft.get("allow_arbitrary_script") is True:
        raise ValueError("Unrestricted shell/scripts are not allowed")
    actions = draft["actions"]
    if not isinstance(actions, list) or not actions or any(a not in TYPED_ACTIONS for a in actions):
        raise ValueError("Invalid typed actions")
    return {
        "valid": True,
        "structure": "trigger_conditions_actions_verification",
        "preview_supported": True,
        "simulation_mode": True,
        "activated": False,
        "authority": "none",
        "automatic_write": False,
    }


def apply_infrastructure_profile(profile, adjustments, emergency_stop=False):
    """F131: operational profiles — never disable critical monitoring or bypass Stop."""
    if profile not in PROFILES:
        raise ValueError("Unsupported profile")
    if not isinstance(adjustments, dict):
        raise ValueError("Invalid adjustments")
    if adjustments.get("disable_critical_monitoring") is True:
        raise ValueError("Profiles must not disable critical monitoring")
    if adjustments.get("bypass_emergency_stop") is True:
        raise ValueError("Profiles must not bypass Emergency Stop")
    if emergency_stop is True and profile != "emergency":
        return {
            "profile": "emergency",
            "forced_by_emergency_stop": True,
            "adjustments_applied": False,
            "authority": "none",
            "automatic_write": False,
        }
    allowed = {}
    for key in ("notification_priorities", "monitoring_frequency", "diagnostic_priorities", "maintenance_preferences", "ai_compute_preferences"):
        if key in adjustments:
            allowed[key] = adjustments[key]
    return {
        "profile": profile,
        "adjustments": allowed,
        "config_changes_require_validated_plan": True,
        "critical_monitoring_disabled": False,
        "emergency_stop_bypassed": False,
        "authority": "none",
        "automatic_write": False,
    }


def classify_notification(event, quiet_hours=False, escalation_rules=None):
    """F132: context-aware notification intelligence."""
    if not isinstance(event, dict):
        raise ValueError("Invalid event")
    escalation_rules = escalation_rules if isinstance(escalation_rules, dict) else {}
    kind = event.get("class")
    if event.get("safety_critical") is True or event.get("immediate") is True:
        kind = "immediate_action"
    elif kind not in NOTIFICATION_CLASSES:
        # Derive
        if event.get("safety_critical") is True or event.get("immediate") is True:
            kind = "immediate_action"
        elif event.get("resolved") is True:
            kind = "resolved"
        elif event.get("duplicate") is True:
            kind = "duplicate_symptom"
        elif event.get("maintenance") is True:
            kind = "expected_maintenance"
        elif event.get("important") is True:
            kind = "important_nonurgent"
        else:
            kind = "informational"
    deliver = True
    if quiet_hours and kind in ("informational", "expected_maintenance", "duplicate_symptom"):
        deliver = False
    if kind == "immediate_action" and escalation_rules.get("critical"):
        deliver = True
    return {
        "class": kind,
        "deliver": deliver,
        "grouped": event.get("group_id"),
        "quiet_hours_respected": quiet_hours,
        "escalation_applied": kind == "immediate_action" and bool(escalation_rules.get("critical")),
        "authority": "none",
    }


def prepare_maintenance(prerequisites):
    """F133: maintenance preparation — never auto-start disruptive work from calendar alone."""
    if not isinstance(prerequisites, dict):
        raise ValueError("Invalid prerequisites")
    required_flags = (
        "service_availability_ok",
        "config_backups_ok",
        "dependency_health_ok",
        "recovery_readiness_ok",
        "redundancy_available",
    )
    missing = [k for k in required_flags if prerequisites.get(k) is not True]
    active_plex = prerequisites.get("active_plex_sessions")
    active_incidents = prerequisites.get("active_incidents")
    if type(active_plex) is not int or active_plex != 0:
        missing.append("active_plex_sessions")
    if type(active_incidents) is not int or active_incidents != 0:
        missing.append("active_incidents")
    return {
        "ready": not missing,
        "missing": missing,
        "recommend_postponement": bool(missing),
        "automatic_start_from_calendar": False,
        "authority": "none",
        "automatic_write": False,
    }


def shortcuts_safe_actions(action, authenticated=False, expose_admin_token=False):
    """F134: Apple Shortcuts safe read interface — no admin tokens in URLs, no voice writes."""
    if expose_admin_token is True:
        raise ValueError("Administrator tokens must not be exposed through shortcut URLs")
    if action not in SHORTCUT_ACTIONS:
        raise ValueError("Unsupported shortcut action")
    if authenticated is not True:
        return {"allowed": False, "reason": "authentication_required", "authority": "none", "physical_write": False}
    return {
        "allowed": True,
        "action": action,
        "physical_write": False,
        "voice_write_authorized": False,
        "admin_token_in_url": False,
        "authority": "none",
        "automatic_write": False,
    }


def personal_automation_collect(database, payload, now=None):
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid automation payload")
    result = {
        "emergency_dns": payload.get("emergency_dns"),
        "power": payload.get("power"),
        "automation": payload.get("automation"),
        "builder": payload.get("builder"),
        "profile": payload.get("profile"),
        "notifications": payload.get("notifications"),
        "maintenance": payload.get("maintenance"),
        "shortcuts": payload.get("shortcuts"),
        "execution_authorization": False,
        "authority": "none",
        "automatic_write": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS personal_automation_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM personal_automation_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "execution_authorization": False, "automatic_write": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO personal_automation_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def personal_automation_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='personal_automation_latest'").fetchone():
            return {"authority": "none", "execution_authorization": False, "automatic_write": False}
        row = db.execute("SELECT observed,result FROM personal_automation_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "execution_authorization": False, "automatic_write": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["execution_authorization"] = False
    value["automatic_write"] = False
    value["observed"] = stamp
    return value


def personal_automation_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PERSONAL_AUTOMATION_ENABLED") == "1":
                payload = live_payload_or_skip(
                    "INFRAOPS_PERSONAL_AUTOMATION_TEST_INJECT",
                    "INFRAOPS_PERSONAL_AUTOMATION_PAYLOAD",
                    "{}",
                )
                if substantive_payload(payload):
                    personal_automation_collect(DB, payload)
        except Exception as exc:
            log_worker_failure('personal_automation', exc)
        time.sleep(120)
