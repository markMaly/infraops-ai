"""F92: cross-site disaster-recovery planning and isolated tests — no assumed capacity."""
from .worker_diagnostics import log_worker_failure
import hashlib
import hmac
import json
import math
import os
import re
import sqlite3
import stat
import time
from contextlib import closing
from pathlib import Path

from .worker_inputs import live_payload_or_skip, env_json, env_flag
from .remote_site_agent import remote_report_current, remote_site_agent_enrollment

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_HEX = re.compile(r"[a-f0-9]{64}")
_ARTIFACT_MAX = 16 * 1024 * 1024
_MANIFEST_MAX = 65536
CAPABILITY_KEYS = (
    "encrypted_config_backups",
    "operational_db_backups",
    "recovery_manifests",
    "remote_monitoring",
    "independent_management",
    "emergency_dns",
    "lightweight_control_plane",
)
DR_ATTEST_MAC_PREFIX = b"infraops:cross-site-dr-attest:v1\x00"
SNAPSHOT_PLAN_KEYS = frozenset({
    "plan_id", "primary_site", "secondary_site", "capabilities_present", "capabilities_missing",
    "secondary_capacity_sufficient", "capacity_assumed", "tests", "capacity_observed",
    "missing_tests", "restoration_planning_only", "failover_enabled", "ready_for_failover",
    "authority", "status",
})


def cross_site_dr_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("DR enrollment requires exactly one plan")
    entry = entries[0]
    required = {"plan_id", "primary_site", "secondary_site", "capabilities"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError("Invalid DR plan")
    plan_id, primary, secondary, caps = (
        entry["plan_id"],
        entry["primary_site"],
        entry["secondary_site"],
        entry["capabilities"],
    )
    if not isinstance(plan_id, str) or not _ID.fullmatch(plan_id):
        raise ValueError("Invalid plan_id")
    if {primary, secondary} != {"bernolakovo", "malachov"}:
        raise ValueError("DR sites must be bernolakovo and malachov")
    if not isinstance(caps, dict) or set(caps) - set(CAPABILITY_KEYS):
        raise ValueError("Invalid capabilities map")
    normalized = {}
    for key in CAPABILITY_KEYS:
        value = caps.get(key, False)
        if value is not True and value is not False:
            raise ValueError("Capability flags must be boolean")
        normalized[key] = value
    return [{
        "plan_id": plan_id,
        "primary_site": primary,
        "secondary_site": secondary,
        "capabilities": normalized,
    }]


def evaluate_dr_readiness(plan, capacity_evidence, tests, now=None, *, artifact_verifier=None):
    now = time.time() if now is None else now
    """Plan restoration and isolated tests; never enable failover without verified capacity."""
    if not isinstance(capacity_evidence, dict):
        raise ValueError("Invalid capacity evidence")
    if not isinstance(tests, list) or len(tests) > 32:
        raise ValueError("Invalid DR tests")
    sufficient = capacity_evidence.get("secondary_capacity_sufficient")
    if sufficient is not True and sufficient is not False and sufficient is not None:
        raise ValueError("Invalid secondary_capacity_sufficient")
    # Default: do not assume secondary has enough capacity.
    if sufficient is None:
        sufficient = False
    stamp = capacity_evidence.get("observed")
    if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
        raise ValueError("Invalid DR clock")
    capacity_fresh = type(stamp) in (int, float) and math.isfinite(stamp) and 0 <= stamp and -5 <= now - stamp <= 900
    sufficient = sufficient is True and capacity_fresh and capacity_evidence.get("site_id") == plan["secondary_site"]
    verified_tests = []
    seen = set()
    for test in tests:
        if not isinstance(test, dict) or not {"name", "isolated", "passed"} <= set(test) or set(test) - {"name", "isolated", "passed", "observed", "site_id", "artifact_id", "sha256", "run_id"}:
            raise ValueError("Invalid DR test record")
        name, isolated, passed = test["name"], test["isolated"], test["passed"]
        if not isinstance(name, str) or not _ID.fullmatch(name):
            raise ValueError("Invalid test name")
        if isolated is not True:
            raise ValueError("DR tests must be isolated")
        if passed is not True and passed is not False:
            raise ValueError("Invalid test passed flag")
        if name in seen:
            raise ValueError("Duplicate DR test")
        seen.add(name)
        stamp = test.get("observed")
        fresh = type(stamp) in (int, float) and math.isfinite(stamp) and 0 <= stamp and -5 <= now - stamp <= 30 * 86400
        artifact_ok = all(isinstance(test.get(k),str) and _ID.fullmatch(test[k]) for k in ("artifact_id","run_id")) and isinstance(test.get("sha256"),str) and re.fullmatch(r"[a-f0-9]{64}",test["sha256"]) is not None
        # Never invoke a verifier for stale, failed or wrong-site evidence.
        independent = False
        if artifact_ok and fresh and passed is True and test.get("site_id") == plan["secondary_site"] and callable(artifact_verifier):
            try:
                independent = artifact_verifier(plan,test) is True
            except Exception:
                # Unavailable verification is not a successful DR rehearsal.
                independent = False
        verified_tests.append({"name": name, "isolated": True, "passed": passed, "observed": stamp, "verified": bool(fresh and test.get("site_id") == plan["secondary_site"] and independent), "artifact_id":test.get("artifact_id"), "sha256":test.get("sha256"), "run_id":test.get("run_id")})
    required_tests = {"config_restore", "database_restore", "manifest_restore", "remote_monitoring", "management_path", "dns_recovery", "control_plane_restore"}
    all_passed = required_tests <= seen and all(t["passed"] and t["verified"] for t in verified_tests)
    present = [k for k, v in plan["capabilities"].items() if v]
    missing = [k for k, v in plan["capabilities"].items() if not v]
    failover_enabled = False  # never auto-enable
    return {
        "plan_id": plan["plan_id"],
        "primary_site": plan["primary_site"],
        "secondary_site": plan["secondary_site"],
        "capabilities_present": present,
        "capabilities_missing": missing,
        "secondary_capacity_sufficient": sufficient,
        "capacity_assumed": False,
        "tests": verified_tests,
        "capacity_observed": capacity_evidence.get("observed"),
        "missing_tests": sorted(required_tests - seen),
        "restoration_planning_only": True,
        "failover_enabled": failover_enabled,
        "ready_for_failover": bool(sufficient and all_passed and not missing),
        "authority": "none",
    }


def cross_site_dr_collect(database, enrollment, capacity_evidence, tests, now=None, *, artifact_verifier=None):
    now = time.time() if now is None else now
    plans = cross_site_dr_enrollment(enrollment)
    if capacity_evidence is None or tests is None:
        result = {"plan_id": plans[0]["plan_id"], "primary_site": plans[0]["primary_site"], "secondary_site": plans[0]["secondary_site"], "status": "unavailable", "ready_for_failover": False, "authority": "none", "failover_enabled": False}
    else:
        result = evaluate_dr_readiness(plans[0], capacity_evidence, tests, now, artifact_verifier=artifact_verifier)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cross_site_dr_latest (plan_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT observed FROM cross_site_dr_latest WHERE plan_id=?", (result["plan_id"],)
        ).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO cross_site_dr_latest VALUES (?,?,?)",
            (result["plan_id"], now, json.dumps(result)),
        )


def cross_site_dr_snapshot(database, now=None):
    now = time.time() if now is None else now
    empty = {"plans": [], "authority": "none", "failover_enabled": False, "capacity_assumed": False}
    if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
        return empty
    try:
        with closing(sqlite3.connect(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cross_site_dr_latest'").fetchone():
                return empty
            rows = db.execute("SELECT plan_id,observed,result FROM cross_site_dr_latest ORDER BY plan_id LIMIT 4").fetchall()
    except Exception:
        return empty
    plans = []
    for plan_id, stamp, raw in rows:
        try:
            if not isinstance(plan_id, str) or not _ID.fullmatch(plan_id):
                continue
            if type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp < 0:
                continue
            if not isinstance(raw, str) or not raw or len(raw) > 262144:
                continue
            value = json.loads(raw)
            if not isinstance(value, dict):
                continue
            # Database identity is authoritative; payload cannot override it.
            value.pop("plan_id", None)
            value.pop("observed", None)
            if not set(value) <= SNAPSHOT_PLAN_KEYS:
                continue
            capacity_stamp = value.get("capacity_observed")
            tests = value.get("tests", [])
            stale = (
                not -5 <= now - stamp <= 900
                or type(capacity_stamp) not in (int, float)
                or not math.isfinite(capacity_stamp)
                or not -5 <= now - capacity_stamp <= 900
                or not isinstance(tests, list)
                or any(
                    not isinstance(t, dict)
                    or type(t.get("observed")) not in (int, float)
                    or not math.isfinite(t["observed"])
                    or not -5 <= now - t["observed"] <= 30 * 86400
                    for t in tests
                )
            )
            if value.get("status") == "unavailable" or stale:
                if value.get("status") != "unavailable":
                    value["status"] = "stale"
                ready = False
            else:
                ready = value.get("ready_for_failover") is True
            primary = value.get("primary_site")
            secondary = value.get("secondary_site")
            if primary not in (None, "bernolakovo", "malachov") or secondary not in (None, "bernolakovo", "malachov"):
                ready = False
            plans.append({
                **value,
                "plan_id": plan_id,
                "observed": stamp,
                "ready_for_failover": ready,
                "authority": "none",
                "failover_enabled": False,
                "capacity_assumed": False,
            })
        except Exception:
            continue
    return {"plans": plans, "authority": "none", "failover_enabled": False, "capacity_assumed": False}


def cross_site_dr_live_evidence(database, enrollment, agent_id, now=None, *, remote_enrollment=None, remote_keys=None):
    """Read only current authenticated observations from the explicitly pinned agent."""
    now = time.time() if now is None else now
    plan = cross_site_dr_enrollment(enrollment)[0]
    if not isinstance(agent_id,str) or not _ID.fullmatch(agent_id):
        return None,None
    if remote_enrollment is None or remote_keys is None:
        return None,None
    if not any(a["agent_id"] == agent_id and a["site_id"] == plan["secondary_site"] for a in remote_site_agent_enrollment(remote_enrollment)):
        return None,None
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_site_agent_latest'").fetchone():
            return None,None
        row = db.execute("SELECT observed,result FROM remote_site_agent_latest WHERE agent_id=?", (agent_id,)).fetchone()
    if not row or not -5 <= now-row[0] <= 300:
        return None,None
    report = json.loads(row[1])
    if not remote_report_current(report,agent_id,remote_enrollment,remote_keys):
        return None,None
    if report.get("authenticated_transport") is not True or report.get("site_id") != plan["secondary_site"] or report.get("connectivity_up") is not True:
        return None,None
    capacity, tests = None, None
    for event in report.get("buffered", []):
        source=event.get("source_observed")
        if event.get("kind") != "diagnostic" or event.get("held_during_outage") is not False or event.get("live_evidence") is not True or type(source) not in (int,float) or not -5<=now-source<=300:
            continue
        payload = event.get("payload", {})
        if payload.get("type") != "dr_readiness" or payload.get("plan_id") != plan["plan_id"]:
            continue
        if capacity is not None:
            return None,None
        capacity, tests = payload.get("capacity"), payload.get("tests")
        if not isinstance(capacity,dict) or not isinstance(tests,list):
            return None,None
        if capacity.get("site_id") != plan["secondary_site"]:
            return None,None
        stamp = capacity.get("observed")
        if type(stamp) not in (int,float) or not -5 <= row[0]-stamp <= 900 or not -5 <= now-stamp <= 900:
            return None,None
    return capacity,tests


def _ownership_ok(info):
    if not hasattr(os, "geteuid"):
        # Windows lab hosts cannot enforce POSIX uid/mode bits; require explicit lab flag.
        return os.environ.get("INFRAOPS_CROSS_SITE_DR_ATTESTATION_LAB") == "1"
    if info.st_uid not in (0, os.geteuid()):
        return False
    # Group/other write bits are never acceptable on the attestation trust boundary.
    return (info.st_mode & 0o022) == 0


def _trusted_attest_path(root, name):
    """Open a regular file child of the attestation root via FD."""
    if not isinstance(name, str) or "/" in name or "\\" in name or name in (".", "..") or not name:
        return None
    path = root / name
    if path.parent.resolve() != root.resolve():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            return None
        if not _ownership_ok(info):
            os.close(fd)
            return None
        return fd
    except Exception:
        os.close(fd)
        return None


def _read_bounded(fd, limit):
    chunks = []
    total = 0
    while total <= limit:
        block = os.read(fd, min(65536, limit + 1 - total))
        if not block:
            break
        total += len(block)
        if total > limit:
            return None
        chunks.append(block)
    return b"".join(chunks)


def _load_trusted_signers(root):
    fd = _trusted_attest_path(root, "signers.json")
    if fd is None:
        return None
    try:
        raw = _read_bounded(fd, _MANIFEST_MAX)
    finally:
        os.close(fd)
    if raw is None:
        return None
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or set(payload) != {"verifier_id", "signers"}:
        return None
    verifier_id = payload["verifier_id"]
    signers = payload["signers"]
    if not isinstance(verifier_id, str) or not _ID.fullmatch(verifier_id):
        return None
    if not isinstance(signers, dict) or not signers or len(signers) > 32:
        return None
    out = {}
    seen_secrets = set()
    for key_id, secret in signers.items():
        if not isinstance(key_id, str) or not _ID.fullmatch(key_id):
            return None
        if not isinstance(secret, str) or not re.fullmatch(r"[a-f0-9]{64}", secret):
            return None
        if secret in seen_secrets:
            return None
        seen_secrets.add(secret)
        out[key_id] = bytes.fromhex(secret)
    return {"verifier_id": verifier_id, "signers": out}


def _attest_mac(key, body):
    material = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(material) > _MANIFEST_MAX:
        raise ValueError("Attestation body too large")
    return hmac.new(key, DR_ATTEST_MAC_PREFIX + material, hashlib.sha256).hexdigest()


def build_dr_attestation(*, plan_id, site_id, run_id, test_name, test_passed, artifact_id, artifact_sha256, created, signer_id, verifier_id, key, nonce=None):
    """Lab/helper: construct a signed DR attestation manifest body."""
    import secrets
    body = {
        "version": 1,
        "verifier_id": verifier_id,
        "signer_id": signer_id,
        "plan_id": plan_id,
        "site_id": site_id,
        "run_id": run_id,
        "test_name": test_name,
        "test_passed": test_passed is True,
        "artifact_id": artifact_id,
        "artifact_sha256": artifact_sha256,
        "created": float(created),
        "nonce": nonce or secrets.token_hex(32),
    }
    return {**body, "mac": _attest_mac(key, body)}


def load_artifact_verifier(path=None, *, now_fn=None):
    """Load FD-backed signed attestation verifier. Digest markers alone never verify."""
    raw = path if path is not None else os.environ.get("INFRAOPS_CROSS_SITE_DR_ATTESTATION_DIR", "")
    if not isinstance(raw, str) or not raw:
        return None
    root = Path(raw)
    try:
        if not root.is_absolute() or root.resolve() != root:
            return None
        info = root.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or not _ownership_ok(info):
            return None
    except OSError:
        return None
    enrolled = _load_trusted_signers(root)
    if enrolled is None:
        return None
    clock = now_fn or time.time
    seen_nonces = set()

    def verify(plan, test):
        try:
            artifact_id = test.get("artifact_id")
            digest = test.get("sha256")
            run_id = test.get("run_id")
            name = test.get("name")
            if not isinstance(artifact_id, str) or not _ID.fullmatch(artifact_id):
                return False
            if not isinstance(digest, str) or not _HEX.fullmatch(digest):
                return False
            if not isinstance(run_id, str) or not _ID.fullmatch(run_id):
                return False
            if not isinstance(name, str) or not _ID.fullmatch(name):
                return False
            if test.get("site_id") != plan.get("secondary_site") or plan.get("plan_id") is None:
                return False
            if test.get("passed") is not True or test.get("isolated") is not True:
                return False
            # Digest-only markers are explicitly insufficient.
            marker = root / (artifact_id + ".sha256")
            if marker.exists() and not (root / (artifact_id + ".attest.json")).exists():
                return False
            manifest_name = artifact_id + ".attest.json"
            mfd = _trusted_attest_path(root, manifest_name)
            if mfd is None:
                return False
            try:
                manifest_raw = _read_bounded(mfd, _MANIFEST_MAX)
            finally:
                os.close(mfd)
            if manifest_raw is None:
                return False
            manifest = json.loads(manifest_raw.decode("utf-8"))
            required = {
                "version", "verifier_id", "signer_id", "plan_id", "site_id", "run_id",
                "test_name", "test_passed", "artifact_id", "artifact_sha256", "created", "nonce", "mac",
            }
            if not isinstance(manifest, dict) or set(manifest) != required:
                return False
            if manifest["version"] != 1:
                return False
            if manifest["verifier_id"] != enrolled["verifier_id"]:
                return False
            key = enrolled["signers"].get(manifest["signer_id"])
            if key is None:
                return False
            for field in ("plan_id", "site_id", "run_id", "test_name", "artifact_id", "signer_id", "verifier_id"):
                if not isinstance(manifest[field], str) or not _ID.fullmatch(manifest[field]):
                    return False
            if not isinstance(manifest["artifact_sha256"], str) or not _HEX.fullmatch(manifest["artifact_sha256"]):
                return False
            if not isinstance(manifest["nonce"], str) or not _HEX.fullmatch(manifest["nonce"]):
                return False
            if not isinstance(manifest["mac"], str) or not _HEX.fullmatch(manifest["mac"]):
                return False
            if manifest["test_passed"] is not True:
                return False
            created = manifest["created"]
            now = clock()
            if type(created) not in (int, float) or not math.isfinite(created) or created < 0:
                return False
            if type(now) not in (int, float) or not math.isfinite(now) or not -5 <= now - created <= 30 * 86400:
                return False
            if (
                manifest["plan_id"] != plan["plan_id"]
                or manifest["site_id"] != plan["secondary_site"]
                or manifest["site_id"] != test.get("site_id")
                or manifest["run_id"] != run_id
                or manifest["test_name"] != name
                or manifest["artifact_id"] != artifact_id
                or manifest["artifact_sha256"] != digest
            ):
                return False
            body = {k: v for k, v in manifest.items() if k != "mac"}
            if not hmac.compare_digest(manifest["mac"], _attest_mac(key, body)):
                return False
            nonce_key = (manifest["signer_id"], manifest["nonce"])
            if nonce_key in seen_nonces:
                return False
            afd = _trusted_attest_path(root, artifact_id + ".artifact")
            if afd is None:
                return False
            try:
                artifact_raw = _read_bounded(afd, _ARTIFACT_MAX)
            finally:
                os.close(afd)
            if artifact_raw is None:
                return False
            actual = hashlib.sha256(artifact_raw).hexdigest()
            if not hmac.compare_digest(actual, digest) or not hmac.compare_digest(actual, manifest["artifact_sha256"]):
                return False
            seen_nonces.add(nonce_key)
            return True
        except Exception:
            return False

    return verify


def cross_site_dr_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CROSS_SITE_DR_ENABLED") == "1":
                enrollment = json.loads(os.environ.get("INFRAOPS_CROSS_SITE_DR_ENROLLMENT", "[]"))
                capacity = live_payload_or_skip("INFRAOPS_CROSS_SITE_DR_TEST_INJECT", "INFRAOPS_CROSS_SITE_DR_CAPACITY", "{}")
                tests = live_payload_or_skip("INFRAOPS_CROSS_SITE_DR_TEST_INJECT", "INFRAOPS_CROSS_SITE_DR_TESTS", "[]")
                if capacity is None and tests is None:
                    from .worker_inputs import env_json, env_flag
                    if env_flag("INFRAOPS_REMOTE_SITE_AGENT_ENABLED"):
                        capacity, tests = cross_site_dr_live_evidence(DB, enrollment, os.environ.get("INFRAOPS_CROSS_SITE_DR_AGENT_ID"), remote_enrollment=env_json("INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT","[]"), remote_keys=json.loads(os.environ.get("INFRAOPS_REMOTE_SITE_AGENT_KEYS","{}")))
                verifier = load_artifact_verifier()
                cross_site_dr_collect(DB, enrollment, capacity, tests, artifact_verifier=verifier)
        except Exception as exc:
            log_worker_failure('cross_site_dr', exc)
        time.sleep(300)
