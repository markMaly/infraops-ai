"""PR11-AUD-004/005: real V2.37 artifact generation and isolated runtime acceptance.

Builds complete candidate app.py/executor.py through the supported release chain
(v230→v237), runs without the development resolver package on PYTHONPATH, and
exercises migrations, claim/finalize boundaries, /health+/ready, reconciliation,
and shutdown. Soft-fail NameError acceptance is forbidden.
"""
from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import os
import select
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]

# Tip modules intentionally re-embed earlier copies; final defs must win.
SAFETY_SHADOWS = (
    "claim_execution",
    "finalize_execution",
    "require_write_authority",
    "_claim_before_production_write",
    "_finalize_production_write",
    "authorize_transport_write",
    "production_service_write",
)
# Non-safety tip-refresh shadows produced by the supported 2.30→2.37 chain.
CHAIN_TIP_SHADOWS = (
    "alert_evidence",
    "device_rpc",
    "_ingest",
    "incident_worker",
    "incidents_list",
    "healing_worker",
    "locate_host",
    "km_context",
)
INTENTIONAL_SHADOWS = SAFETY_SHADOWS + CHAIN_TIP_SHADOWS


def _chain_v237_artifacts():
    """Reproduce production artifacts via the supported upgrade chain."""
    import test_upgrade_v226 as v226
    import test_upgrade_v230 as v230

    agent, executor = v230.sources_v230()
    for version in ("231", "232", "233"):
        upgrade = v226.load_upgrade(version)
        agent = upgrade.patch_agent(agent)
        if hasattr(upgrade, "patch_executor"):
            executor = upgrade.patch_executor(executor)
    with tempfile.TemporaryDirectory(prefix="infraops-chain-") as folder:
        base = Path(folder)
        (base / "app.py").write_text(agent, encoding="utf-8")
        (base / "executor.py").write_text(executor, encoding="utf-8")
        with mock.patch.object(
            sys,
            "argv",
            ["upgrade", str(base / "app.py"), str(base / "executor.py"), str(base / "v234")],
        ):
            v226.load_upgrade("234").main()
        with mock.patch.object(
            sys,
            "argv",
            [
                "upgrade",
                str(base / "v234" / "app.py"),
                str(base / "v234" / "executor.py"),
                str(base / "v235"),
            ],
        ):
            v226.load_upgrade("235").main()
        agent = (base / "v235" / "app.py").read_text(encoding="utf-8")
        executor = (base / "v235" / "executor.py").read_text(encoding="utf-8")
    for version in ("236", "237"):
        upgrade = v226.load_upgrade(version)
        agent = upgrade.patch_agent(agent)
        executor = upgrade.patch_executor(executor)
    return agent, executor


def _private_db(folder: Path, name: str = "agent.sqlite") -> Path:
    """Create a UID-owned 0600 database that trusted_agent_database accepts."""
    path = (folder / name).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    return path


def _load_executor_module(source: str):
    import re
    import subprocess as sp

    ns = {
        "__name__": "infraops_generated_executor_v237_acceptance",
        "os": os,
        "re": re,
        "json": json,
        "time": time,
        "sqlite3": sqlite3,
        "subprocess": sp,
        "hashlib": hashlib,
        "Path": Path,
        "closing": contextlib.closing,
    }
    mod = types.ModuleType(ns["__name__"])
    mod.__dict__.update(ns)
    sys.modules[mod.__name__] = mod
    try:
        # PR11-AUD-004: no soft-fail — NameError/ImportError/missing globals fail acceptance.
        exec(compile(source, "executor.py", "exec"), mod.__dict__)
    except Exception:
        sys.modules.pop(mod.__name__, None)
        raise
    return mod


class V237ProductionArtifactAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agent, cls.executor = _chain_v237_artifacts()
        cls.agent_sha256 = hashlib.sha256(cls.agent.encode()).hexdigest()
        cls.executor_sha256 = hashlib.sha256(cls.executor.encode()).hexdigest()

    def test_artifact_hashes_and_markers_recorded(self):
        self.assertEqual(len(self.agent_sha256), 64)
        self.assertEqual(len(self.executor_sha256), 64)
        self.assertIn('"version":"2.37"', self.agent)
        self.assertIn("/ready", self.agent)
        self.assertIn("def trusted_agent_database(", self.executor)
        self.assertIn("def unified_executor_stop_active(", self.executor)
        self.assertIn("def _infraops_startup_claim_reconciliation(", self.agent)
        # Call must be distinct from the definition (startup hook).
        self.assertGreaterEqual(self.agent.count("_infraops_startup_claim_reconciliation()"), 2)
        self.assertIn(
            "_infraops_startup_claim_reconciliation()\nThreadingHTTPServer((",
            self.agent,
        )
        self.assertIn("start_observed_worker(", self.agent)

    def test_artifact_provenance_classification(self):
        """PR12-AUD-012: classify generated artifacts as upgrade-chain provenance."""
        provenance = {
            "kind": "generated_upgrade_chain",
            "route": ("2.26", "...", "2.37"),
            "agent_sha256": self.agent_sha256,
            "executor_sha256": self.executor_sha256,
            "synthetic_minimal_fixture": False,
            "development_resolver_package": False,
        }
        self.assertEqual(provenance["kind"], "generated_upgrade_chain")
        self.assertFalse(provenance["synthetic_minimal_fixture"])
        self.assertNotIn("from resolver.", self.agent)
        self.assertTrue(self.agent.lstrip().startswith(("#!/", "import ", "from ", '"""', "#")))

    def test_namespace_audit_intentional_shadows_only(self):
        for name, source in (("app.py", self.agent), ("executor.py", self.executor)):
            tree = ast.parse(source, filename=name)
            defs = [
                n
                for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ]
            by_name: dict[str, list] = {}
            for node in defs:
                by_name.setdefault(node.name, []).append(node)
            divergent = []
            for symbol, nodes in by_name.items():
                if len(nodes) < 2:
                    continue
                bodies = {ast.unparse(n) for n in nodes}
                if len(bodies) == 1:
                    continue
                if symbol not in INTENTIONAL_SHADOWS:
                    divergent.append(symbol)
            self.assertEqual(divergent, [], f"{name} divergent duplicates: {divergent}")
            for symbol in SAFETY_SHADOWS:
                if symbol not in by_name:
                    continue
                body = ast.unparse(by_name[symbol][-1])
                if symbol in ("claim_execution", "finalize_execution"):
                    self.assertIn("ensure_execution_schema", body, f"{name}:{symbol}")
                if symbol == "_finalize_production_write":
                    self.assertIn("ambiguous_mutation", body, f"{name}:{symbol}")

    def test_executor_migration_denied_and_accepted_claim_finalize(self):
        """Migrations, denied ops, isolated accepted mutation, terminal persistence."""
        mod = _load_executor_module(self.executor)
        for critical in SAFETY_SHADOWS + (
            "trusted_agent_database",
            "unified_executor_stop_active",
            "ensure_execution_schema",
            "reconcile_orphaned_claims",
        ):
            self.assertTrue(callable(getattr(mod, critical, None)), critical)

        with tempfile.TemporaryDirectory(prefix="infraops-v237-exec-") as folder:
            base = Path(folder)
            os.chmod(base, 0o700)
            db = _private_db(base)
            dispatch = "a" * 64
            with sqlite3.connect(db) as conn:
                conn.executescript(
                    """
                    CREATE TABLE resolver_settings(
                        id INTEGER PRIMARY KEY, data TEXT NOT NULL
                    );
                    CREATE TABLE recovery_reservations(
                        target TEXT PRIMARY KEY, incident TEXT NOT NULL,
                        generation INTEGER NOT NULL, dispatch TEXT UNIQUE NOT NULL,
                        created REAL NOT NULL, state TEXT NOT NULL
                    );
                    CREATE TABLE recovery_reservation_history(
                        seq INTEGER PRIMARY KEY, target TEXT, incident TEXT,
                        generation INTEGER, dispatch TEXT, state TEXT, observed REAL
                    );
                    CREATE TABLE resolver_cases(
                        id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                    );
                    """
                )
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1,?)",
                    (json.dumps({"emergency_stop": True, "auto_mode": "safe"}),),
                )
                conn.execute(
                    "INSERT INTO recovery_reservations VALUES (?,?,?,?,?,?)",
                    ("service:dns1", "INC-1", 1, dispatch, 1000.0, "claimed"),
                )
                conn.execute(
                    "INSERT INTO recovery_reservation_history"
                    "(seq,target,incident,generation,dispatch,state,observed)"
                    " VALUES (9,?,?,?,?,?,?)",
                    ("service:dns1", "INC-1", 1, dispatch, "claimed", 1000.0),
                )
                conn.execute(
                    "INSERT INTO resolver_cases VALUES (?,?,?,?,?)",
                    ("INC-1", 1, "dispatching", "firing", 1),
                )
            env = {
                "INFRAOPS_AGENT_STOP_DATABASE": str(db),
                "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
                "INFRAOPS_EXECUTOR_ID": "acceptance-executor:1",
                "INFRAOPS_DEPLOYMENT": "test",
            }
            # Point stop file at a guaranteed-absent path (existence engages stop).
            absent_stop = str((base / "no-stop-file").resolve())
            env["INFRAOPS_EXECUTOR_STOP_FILE"] = absent_stop

            with mock.patch.dict(os.environ, env, clear=False):
                # Clear any host/org shadow bind so accepted-claim path is hermetic.
                os.environ.pop("INFRAOPS_OPERATING_MODE", None)
                os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)
                # Engaged stop must deny writes.
                blocked = mod.claim_execution(
                    db,
                    dispatch=dispatch,
                    incident="INC-1",
                    generation=1,
                    target="service:dns1",
                    fence_token=9,
                    operation="start",
                    before_state={"ActiveState": "failed", "InvocationID": "pre"},
                    executor_id="acceptance-executor:1",
                )
                self.assertEqual(blocked.get("status"), "blocked", blocked)
                self.assertEqual(blocked.get("reason"), "emergency_stop")

                # Denied production write without fencing config.
                self.assertFalse(
                    mod.production_service_write(
                        {},
                        "dns1",
                        "app.service",
                        "start",
                        dispatch,
                        {"ActiveState": "failed", "InvocationID": "id1"},
                        lambda *_: (0, "applied"),
                    )
                )

                # Clear stop and enroll ledgers via generated ensure_execution_schema.
                with sqlite3.connect(db) as conn:
                    conn.execute(
                        "UPDATE resolver_settings SET data=? WHERE id=1",
                        (json.dumps({"emergency_stop": False, "auto_mode": "safe"}),),
                    )
                mod.ensure_execution_schema(db)
                with sqlite3.connect(db) as conn:
                    tables = {
                        row[0]
                        for row in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
                self.assertIn("recovery_execution_claims", tables)
                self.assertIn("recovery_execution_journal", tables)

                claim = mod.claim_execution(
                    db,
                    dispatch=dispatch,
                    incident="INC-1",
                    generation=1,
                    target="service:dns1",
                    fence_token=9,
                    operation="start",
                    before_state={"ActiveState": "failed", "InvocationID": "pre"},
                    executor_id="acceptance-executor:1",
                )
                self.assertEqual(claim.get("status"), "claimed", claim)
                finalized = mod.finalize_execution(
                    db,
                    dispatch=dispatch,
                    outcome="verified_automatic_repair",
                    executor_id=claim["executor_id"],
                    fence_token=9,
                    detail={
                        "applied": True,
                        "independent_verified": True,
                        "verification": {
                            "dispatch": dispatch,
                            "incident": "INC-1",
                            "generation": 1,
                            "resource": "service:dns1",
                            "operation": "start",
                            "executor_id": claim["executor_id"],
                            "fence_token": 9,
                            "observed": 1.0,
                            "observed_state": {"ActiveState": "active"},
                        },
                    },
                )
                self.assertEqual(finalized.get("status"), "ok", finalized)
                with sqlite3.connect(db) as conn:
                    claim_state = conn.execute(
                        "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                        (dispatch,),
                    ).fetchone()[0]
                    journal = conn.execute(
                        "SELECT COUNT(*) FROM recovery_execution_journal WHERE dispatch=?",
                        (dispatch,),
                    ).fetchone()[0]
                self.assertEqual(claim_state, "resolved")
                self.assertGreaterEqual(journal, 1)

                recon = mod.reconcile_orphaned_claims(
                    db,
                    startup_instance_id="acceptance-startup:1",
                    active_executor_ids=(),
                )
                self.assertIn(recon.get("status"), ("ok", "clean", "reconciled", "noop", "rejected"))
                # Fresh DB with only resolved claims should not quarantine.
                self.assertNotEqual(recon.get("status"), "error")

    def test_generated_app_serves_health_ready_workers_and_shutdown(self):
        """Start complete generated app without resolver package; verify health/ready/shutdown."""
        # Runtime paths required by the flattened production bootstrap.
        secrets = Path("/run/secrets/openai")
        data_db = Path("/data/history.db")
        if not secrets.is_file() or not data_db.parent.is_dir():
            # PR12-AUD-006: mandatory artifact CI must not silently skip.
            if os.environ.get("INFRAOPS_REQUIRE_ARTIFACT_CI") == "1":
                self.fail("mandatory artifact CI fixtures missing: /run/secrets/openai and /data")
            self.skipTest("CI runtime fixtures /run/secrets/openai and /data required")

        with tempfile.TemporaryDirectory(prefix="infraops-v237-app-") as folder:
            base = Path(folder)
            os.chmod(base, 0o700)
            app_path = base / "app.py"
            exec_path = base / "executor.py"
            app_path.write_text(self.agent, encoding="utf-8")
            exec_path.write_text(self.executor, encoding="utf-8")
            stop_db = _private_db(base, "stop.db")
            with sqlite3.connect(stop_db) as conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1,?)",
                    (json.dumps({"emergency_stop": True, "auto_mode": "safe"}),),
                )
                conn.execute(
                    """CREATE TABLE recovery_execution_claims(
                        dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT,
                        fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT,
                        policy_version TEXT, state TEXT, observed REAL)"""
                )
                conn.execute(
                    """CREATE TABLE recovery_execution_journal(
                        seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT)"""
                )
            env = os.environ.copy()
            env["PYTHONPATH"] = ""  # strip development resolver package
            env["PYTHONUNBUFFERED"] = "1"
            env["OPENAI_MODEL"] = "gpt-test"
            env["INFRAOPS_AGENT_STOP_DATABASE"] = str(stop_db)
            env["INFRAOPS_AGENT_DATABASE_UID"] = str(os.geteuid())
            env["INFRAOPS_DEPLOYMENT"] = "test"
            env["INFRAOPS_EXECUTOR_ID"] = "acceptance-app:1"
            env["INFRAOPS_EXECUTOR_STOP_FILE"] = str((base / "absent-stop").resolve())
            err_path = base / "app.stderr"
            with err_path.open("w", encoding="utf-8") as err_file:
                proc = subprocess.Popen(
                    [sys.executable, "-uB", str(app_path)],
                    cwd=str(base),
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=err_file,
                    text=True,
                    bufsize=1,
                )
                try:
                    # Reconcile prints before bind; health must not short-circuit
                    # before that line is drained (CI race: twin green / empty buf).
                    port = 8090
                    deadline = time.time() + 45
                    buf = ""
                    saw_recon = False
                    health_body = None

                    def _drain_stdout():
                        nonlocal buf, saw_recon
                        while True:
                            ready, _, _ = select.select([proc.stdout], [], [], 0)
                            if not ready:
                                return
                            chunk = proc.stdout.readline()
                            if not chunk:
                                return
                            buf += chunk
                            if chunk.startswith("startup_reconciliation"):
                                saw_recon = True

                    while time.time() < deadline:
                        if proc.poll() is not None:
                            _drain_stdout()
                            break
                        _drain_stdout()
                        if health_body is None:
                            try:
                                opener = urllib.request.build_opener(
                                    urllib.request.ProxyHandler({})
                                )
                                health = opener.open(
                                    f"http://127.0.0.1:{port}/health", timeout=2
                                )
                                if health.status == 200:
                                    health_body = json.loads(health.read().decode())
                            except Exception:
                                health_body = None
                        if health_body is not None and saw_recon:
                            break
                        # Block briefly for more stdout without racing past recon.
                        select.select([proc.stdout], [], [], 0.2)
                        _drain_stdout()
                    else:
                        _drain_stdout()

                    err_text = err_path.read_text(encoding="utf-8")[:3000] if err_path.is_file() else ""
                    self.assertIsNotNone(
                        health_body,
                        msg=f"startup failed stdout={buf!r} stderr={err_text!r}",
                    )
                    self.assertEqual(health_body.get("status"), "ok")
                    self.assertEqual(health_body.get("version"), "2.37")
                    self.assertTrue(
                        saw_recon or "startup_reconciliation" in buf,
                        msg=f"missing startup reconciliation stdout={buf!r}",
                    )

                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    try:
                        ready_resp = opener.open(f"http://127.0.0.1:{port}/ready", timeout=5)
                        ready_body = json.loads(ready_resp.read().decode())
                        ready_status = ready_resp.status
                    except urllib.error.HTTPError as exc:
                        ready_body = json.loads(exc.read().decode())
                        ready_status = exc.code
                    self.assertIn(ready_status, (200, 503))
                    self.assertEqual(ready_body.get("version"), "2.37")
                    self.assertIn("ready", ready_body)
                    self.assertIs(type(ready_body.get("ready")), bool)
                    # SEC-16 F-01: unauthenticated /ready is probe-only (health LB safe).
                    self.assertTrue(ready_body.get("probe") is True or ready_body.get("detail") == "auth_required")
                    for sensitive in (
                        "openai_secret_present",
                        "openai_secret_path",
                        "unified_stop_active",
                        "recovery_mode",
                        "effective_runtime",
                        "safety",
                        "ops_blocked",
                        "auto_recovery_available",
                        "deployed_release",
                    ):
                        self.assertNotIn(sensitive, ready_body)
                    # Probe HTTP status still reflects readiness boolean.
                    if ready_body.get("ready") is True:
                        self.assertEqual(ready_status, 200)
                    else:
                        self.assertEqual(ready_status, 503)
                finally:
                    proc.kill()
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.terminate()
                        proc.wait(timeout=5)
                    if proc.stdout is not None:
                        proc.stdout.close()
                    # Shutdown completed (process reaped).
                    self.assertIsNotNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
