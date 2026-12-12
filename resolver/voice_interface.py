"""F97: authenticated voice-compatible read-only interaction surface."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json, test_inject_enabled
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
ALLOWED_INTENTS = frozenset((
    "read_only_question",
    "spoken_diagnostic",
    "operational_summary",
    "follow_up",
))


def voice_interface_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("Voice enrollment requires exactly one profile")
    entry = entries[0]
    required = {"channel", "authenticated", "allow_writes", "allow_security_actions"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError("Invalid voice profile")
    channel, authed, writes, security = (
        entry["channel"],
        entry["authenticated"],
        entry["allow_writes"],
        entry["allow_security_actions"],
    )
    if channel not in ("api", "shortcuts", "homepod_future", "iphone_future"):
        raise ValueError("Unsupported voice channel")
    if authed is not True:
        raise ValueError("Voice interface requires authentication")
    if writes is not False:
        raise ValueError("Voice must not authorize infrastructure writes")
    if security is not False:
        raise ValueError("Voice must not authorize security-sensitive Smart Home actions")
    return [{
        "channel": channel,
        "authenticated": True,
        "allow_writes": False,
        "allow_security_actions": False,
    }]


def handle_voice_request(enrollment, intent, utterance, diagnostic_result=None):
    profile = voice_interface_enrollment(enrollment)[0]
    if intent not in ALLOWED_INTENTS:
        raise ValueError("Unsupported voice intent")
    if not isinstance(utterance, str) or not 1 <= len(utterance) <= 512:
        raise ValueError("Invalid utterance")
    if diagnostic_result is not None and not isinstance(diagnostic_result, dict):
        raise ValueError("Invalid diagnostic_result")
    spoken = None
    if intent == "operational_summary":
        spoken = (diagnostic_result or {}).get("summary") or "No summary available."
    elif intent in ("spoken_diagnostic", "read_only_question", "follow_up"):
        if diagnostic_result and diagnostic_result.get("answer"):
            spoken = str(diagnostic_result["answer"])[:280]
        else:
            spoken = "I do not have enrolled evidence for that yet."
    return {
        "channel": profile["channel"],
        "authenticated": True,
        "intent": intent,
        "spoken": spoken,
        "allow_writes": False,
        "allow_security_actions": False,
        "bypasses_apple_restrictions": False,
        "authority": "none",
    }


def voice_interface_collect(database, enrollment, intent, utterance, diagnostic_result=None, now=None):
    now = time.time() if now is None else now
    result = handle_voice_request(enrollment, intent, utterance, diagnostic_result)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS voice_interface_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "INSERT OR REPLACE INTO voice_interface_latest VALUES (?,?,?)",
            ("latest", now, json.dumps(result)),
        )


def voice_interface_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='voice_interface_latest'").fetchone():
            return {"latest": None, "authority": "none", "allow_writes": False, "allow_security_actions": False}
        row = db.execute("SELECT observed,result FROM voice_interface_latest WHERE scope=? LIMIT 1", ("latest",)).fetchone()
    if not row:
        return {"latest": None, "authority": "none", "allow_writes": False, "allow_security_actions": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["allow_writes"] = False
    value["allow_security_actions"] = False
    return {"latest": value, "observed": stamp, "authority": "none", "allow_writes": False, "allow_security_actions": False}


def voice_interface_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_VOICE_INTERFACE_ENABLED") == "1":
                # NEW-004: utterance/diagnostic are live feeds — only under TEST_INJECT.
                if not test_inject_enabled("INFRAOPS_VOICE_TEST_INJECT"):
                    time.sleep(60)
                    continue
                utterance = os.environ.get("INFRAOPS_VOICE_UTTERANCE", "")
                if utterance:
                    diagnostic = live_payload_or_skip(
                        "INFRAOPS_VOICE_TEST_INJECT",
                        "INFRAOPS_VOICE_DIAGNOSTIC",
                        "null",
                    )
                    voice_interface_collect(
                        DB,
                        env_json("INFRAOPS_VOICE_ENROLLMENT", "[]"),
                        os.environ.get("INFRAOPS_VOICE_INTENT", "read_only_question"),
                        utterance,
                        diagnostic,
                    )
        except Exception as exc:
            log_worker_failure('voice_interface', exc)
        time.sleep(60)
