"""Load V2.38.1 generated runtime modules for package-native remount.

Honest scope (FIX-102 / FIX-110):
  This loader does **not** provide complete package-level module isolation.
  It loads the upgrade-chain flattened ``app.py`` / ``executor.py`` into
  **dedicated** ``sys.modules`` names so remount entrypoints can expose full
  JARVIS UI/API/workers/executor ops without placeholder facades.

  Remaining top-level duplicates inside those flattened files are gated by
  ``scripts/v2381_namespace_collision_gates.py`` +
  ``assert_runtime_namespace_safety()``: incompatible multi-defs must be
  remediated (or body-identical); intentional tip shadows are allowlisted.
  Facades in ``agent_handler`` / ``executor_dispatch`` wrap these modules —
  that is remount packaging, not a claim of full namespace isolation.

Importing this module is side-effect free. HTTP / propose.sock only start from
``agent_main`` / ``executor_main``. Exact ``f98a2ed9`` is never overwritten.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
import sys
import threading
from pathlib import Path
from types import ModuleType

_LOCK = threading.RLock()
_AGENT: ModuleType | None = None
_EXECUTOR: ModuleType | None = None

AGENT_MODULE_NAME = "infraops_v2381_agent_runtime"
EXECUTOR_MODULE_NAME = "infraops_v2381_executor_runtime"
_FORBIDDEN_MODULE_NAMES = frozenset({"app", "executor", "__main__", "agent", "dispatch"})

# Incompatible owners that must not remain divergent multi-defs after v2381.
_INCOMPATIBLE_AGENT = ("_connect", "_claim", "_env_int", "_finite", "normalize_mac")
# Security-critical symbols: if duplicated within an artifact, bodies must match.
_SECURITY_KICKOFF = (
    "assert_write_allowed",
    "require_write_authority",
    "authorize_transport_write",
    "claim_execution",
    "finalize_execution",
    "_claim_before_production_write",
    "_finalize_production_write",
    "production_service_write",
    "trusted_agent_database",
    "unified_executor_stop_active",
    "should_auto_approve_repair",
)
_CHAIN_TIP_SHADOWS = frozenset(
    {
        "_ingest",
        "alert_evidence",
        "device_rpc",
        "healing_worker",
        "incident_worker",
        "incidents_list",
        "km_context",
        "locate_host",
    }
)


def runtime_dir() -> Path:
    configured = (os.environ.get("INFRAOPS_V2381_RUNTIME_DIR") or "").strip()
    if configured:
        return Path(configured)
    candidates = (
        Path("/app/runtime"),
        Path(__file__).resolve().parents[2] / "build" / "v2381-runtime",
    )
    for path in candidates:
        if (path / "app.py").is_file() and (path / "executor.py").is_file():
            return path
    return candidates[1]


def ensure_runtime_materialized(directory: Path | None = None) -> Path:
    path = directory or runtime_dir()
    if (path / "app.py").is_file() and (path / "executor.py").is_file():
        return path
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root))
    from scripts.v2381_materialize_runtime import materialize

    materialize(path)
    return path


def _load_module(name: str, file_path: Path) -> ModuleType:
    if name in _FORBIDDEN_MODULE_NAMES:
        raise RuntimeError(f"runtime_forbidden_module_name:{name}")
    if name not in (AGENT_MODULE_NAME, EXECUTOR_MODULE_NAME):
        raise RuntimeError(f"runtime_unexpected_module_name:{name}")
    spec = importlib.util.spec_from_file_location(name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"runtime_load_failed:{name}")
    mod = importlib.util.module_from_spec(spec)
    # Register under the dedicated name only — never as app/executor.
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_agent_runtime(*, materialize_if_missing: bool = True) -> ModuleType:
    global _AGENT
    with _LOCK:
        if _AGENT is not None:
            return _AGENT
        directory = ensure_runtime_materialized() if materialize_if_missing else runtime_dir()
        app = directory / "app.py"
        if not app.is_file():
            raise RuntimeError("runtime_app_missing:" + str(directory))
        _AGENT = _load_module(AGENT_MODULE_NAME, app)
        return _AGENT


def load_executor_runtime(*, materialize_if_missing: bool = True) -> ModuleType:
    global _EXECUTOR
    with _LOCK:
        if _EXECUTOR is not None:
            return _EXECUTOR
        directory = ensure_runtime_materialized() if materialize_if_missing else runtime_dir()
        path = directory / "executor.py"
        if not path.is_file():
            raise RuntimeError("runtime_executor_missing:" + str(directory))
        _EXECUTOR = _load_module(EXECUTOR_MODULE_NAME, path)
        return _EXECUTOR


def reset_runtime_caches() -> None:
    """Test helper — drop cached modules."""
    global _AGENT, _EXECUTOR
    with _LOCK:
        for name in (AGENT_MODULE_NAME, EXECUTOR_MODULE_NAME):
            sys.modules.pop(name, None)
        _AGENT = None
        _EXECUTOR = None


def _body_hash(source: str, node: ast.AST) -> str:
    seg = ast.get_source_segment(source, node) or ast.dump(node)
    return hashlib.sha256(seg.encode()).hexdigest()


def _semantic_body_hash(node: ast.AST) -> str:
    return hashlib.sha256(ast.dump(node, include_attributes=False).encode()).hexdigest()


def _audit_artifact(source: str, *, label: str) -> dict:
    """Full top-level symbol audit for one flattened artifact (FIX-110)."""
    tree = ast.parse(source)
    functions: dict[str, list[ast.AST]] = {}
    classes: dict[str, list[ast.AST]] = {}
    constants: dict[str, list[ast.AST]] = {}
    mutable_globals: dict[str, list[ast.AST]] = {}
    imports: list[dict] = []

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, []).append(node)
        elif isinstance(node, ast.ClassDef):
            classes.setdefault(node.name, []).append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(
                        {
                            "kind": "import",
                            "module": alias.name,
                            "asname": alias.asname,
                            "lineno": getattr(node, "lineno", None),
                        }
                    )
            else:
                imports.append(
                    {
                        "kind": "from",
                        "module": node.module,
                        "names": [a.name for a in node.names],
                        "lineno": getattr(node, "lineno", None),
                    }
                )
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    name = target.id
                    # ALL_CAPS / dunder → constant; leading _CACHE-style mutables tracked.
                    if name.isupper() or (name.startswith("__") and name.endswith("__")):
                        constants.setdefault(name, []).append(node)
                    else:
                        mutable_globals.setdefault(name, []).append(node)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            if name.isupper():
                constants.setdefault(name, []).append(node)
            else:
                mutable_globals.setdefault(name, []).append(node)

    def _multi(bucket: dict[str, list[ast.AST]]) -> dict[str, int]:
        return {name: len(nodes) for name, nodes in sorted(bucket.items()) if len(nodes) > 1}

    return {
        "label": label,
        "functions": sorted(functions),
        "classes": sorted(classes),
        "constants": sorted(constants),
        "mutable_globals": sorted(mutable_globals),
        "import_count": len(imports),
        "imports_sample": imports[:40],
        "function_count": sum(len(v) for v in functions.values()),
        "class_count": sum(len(v) for v in classes.values()),
        "constant_count": sum(len(v) for v in constants.values()),
        "mutable_global_count": sum(len(v) for v in mutable_globals.values()),
        "multi_def_functions": _multi(functions),
        "multi_def_classes": _multi(classes),
        "multi_def_constants": _multi(constants),
        "multi_def_mutable_globals": _multi(mutable_globals),
        "_buckets": {
            "functions": functions,
            "classes": classes,
            "constants": constants,
            "mutable_globals": mutable_globals,
        },
    }


def assert_runtime_namespace_safety(directory: Path | None = None) -> dict:
    """Audit agent + executor symbols; refuse unresolved incompatible collisions.

    Covers functions, classes, constants, imports, and mutable globals in both
    artifacts (FIX-110). Does **not** claim complete module isolation.
    """
    path = directory or ensure_runtime_materialized()
    agent_src = (path / "app.py").read_text(encoding="utf-8")
    exec_src = (path / "executor.py").read_text(encoding="utf-8")
    agent_audit = _audit_artifact(agent_src, label="agent")
    exec_audit = _audit_artifact(exec_src, label="executor")
    errors: list[str] = []

    agent_funcs: dict[str, list[ast.AST]] = agent_audit["_buckets"]["functions"]
    exec_funcs: dict[str, list[ast.AST]] = exec_audit["_buckets"]["functions"]

    # Agent incompatible multi-defs must be body-identical or remediated.
    for name in _INCOMPATIBLE_AGENT:
        copies = agent_funcs.get(name) or []
        if len(copies) > 1:
            hashes = {_body_hash(agent_src, n) for n in copies}
            if len(hashes) > 1:
                errors.append(f"incompatible_divergent:agent:{name}:count={len(copies)}")

    # Connect qualification required for remount parity.
    qualified = [
        n
        for n in ("_operator_config_connect", "_hybrid_ai_connect", "_grafana_sync_connect")
        if n in agent_funcs
    ]
    if len(agent_funcs.get("_connect") or []) > 1:
        errors.append("connect_still_multi_def")
    if not qualified:
        errors.append("connect_qualification_missing")

    # Security kickoff: duplicated defs in either artifact must be body-identical.
    for name in _SECURITY_KICKOFF:
        for label, src, bucket in (
            ("agent", agent_src, agent_funcs),
            ("executor", exec_src, exec_funcs),
        ):
            copies = bucket.get(name) or []
            if len(copies) > 1:
                hashes = {_semantic_body_hash(n) for n in copies}
                if len(hashes) > 1:
                    errors.append(f"security_divergent:{label}:{name}")

    # Inventory remaining multi-defs (coverage). Incompatible/security already hard-gated.
    # Tip-shadow allowlist and body-identical refreshes are recorded, not auto-passed as
    # "resolved incompatible" — only _INCOMPATIBLE_AGENT / _SECURITY_KICKOFF gate pass/fail.
    soft: list[str] = []
    for label, audit in (("agent", agent_audit), ("executor", exec_audit)):
        for kind in ("functions", "classes", "constants", "mutable_globals"):
            for name, count in (audit.get(f"multi_def_{kind}") or {}).items():
                if label == "agent" and name in _INCOMPATIBLE_AGENT:
                    continue
                if name in _SECURITY_KICKOFF:
                    continue
                if label == "agent" and name in _CHAIN_TIP_SHADOWS:
                    soft.append(f"tip_shadow_multi_def:{label}:{kind}:{name}:count={count}")
                else:
                    soft.append(f"multi_def_inventory:{label}:{kind}:{name}:count={count}")

    # Loader hygiene: dedicated names only; short names must stay unloaded.
    for forbidden in _FORBIDDEN_MODULE_NAMES:
        mod = sys.modules.get(forbidden)
        if mod is not None and getattr(mod, "__file__", None):
            fpath = str(getattr(mod, "__file__", "") or "")
            if fpath.endswith("app.py") or fpath.endswith("executor.py"):
                errors.append(f"forbidden_sys_modules_pollution:{forbidden}")

    if AGENT_MODULE_NAME == EXECUTOR_MODULE_NAME:
        errors.append("agent_executor_share_module_name")

    # Strip internal AST buckets from returned evidence.
    def _public(audit: dict) -> dict:
        return {k: v for k, v in audit.items() if k != "_buckets"}

    evidence = {
        "kind": "v2381_runtime_namespace_safety",
        "complete_module_isolation": False,
        "isolation_model": "dedicated_sys_modules_over_flatten",
        "agent_module": AGENT_MODULE_NAME,
        "executor_module": EXECUTOR_MODULE_NAME,
        "runtime_dir": str(path),
        "qualified_connect": qualified,
        "incompatible_tracked": list(_INCOMPATIBLE_AGENT),
        "security_kickoff_tracked": list(_SECURITY_KICKOFF),
        "agent_audit": _public(agent_audit),
        "executor_audit": _public(exec_audit),
        "executor_symbols_analyzed": True,
        "soft": soft,
        "errors": errors,
        "ok": not errors,
    }
    if errors:
        raise RuntimeError("runtime_namespace_unsafe:" + ",".join(errors))
    return evidence
