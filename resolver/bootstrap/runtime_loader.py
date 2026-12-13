"""Load V2.38.1 generated runtime modules for package-native remount.

Honest scope (FIX-102):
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
_INCOMPATIBLE = ("_connect", "_claim", "_env_int", "_finite", "normalize_mac")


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


def _top_level_defs(source: str) -> dict[str, list[ast.AST]]:
    tree = ast.parse(source)
    found: dict[str, list[ast.AST]] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.setdefault(node.name, []).append(node)
    return found


def _body_hash(source: str, node: ast.AST) -> str:
    seg = ast.get_source_segment(source, node) or ast.dump(node)
    return hashlib.sha256(seg.encode()).hexdigest()


def assert_runtime_namespace_safety(directory: Path | None = None) -> dict:
    """Prove remaining flatten collisions are safe; refuse forbidden module names.

    Returns an evidence dict. Raises ``RuntimeError`` on unsafe collisions or
    loader hygiene failures. Does **not** claim complete module isolation.
    """
    path = directory or ensure_runtime_materialized()
    agent_src = (path / "app.py").read_text(encoding="utf-8")
    exec_src = (path / "executor.py").read_text(encoding="utf-8")
    agent_defs = _top_level_defs(agent_src)
    errors: list[str] = []

    for name in _INCOMPATIBLE:
        copies = agent_defs.get(name) or []
        if len(copies) > 1:
            hashes = {_body_hash(agent_src, n) for n in copies}
            if len(hashes) > 1:
                errors.append(f"incompatible_divergent:{name}:count={len(copies)}")
    # Connect qualification required for remount parity.
    qualified = [
        n
        for n in ("_operator_config_connect", "_hybrid_ai_connect", "_grafana_sync_connect")
        if n in agent_defs
    ]
    if len(agent_defs.get("_connect") or []) > 1:
        errors.append("connect_still_multi_def")
    if not qualified and "_connect" in agent_defs:
        # Single _connect without qualification is only OK if no multi-def risk —
        # remount still requires qualified helpers when collisions existed.
        pass
    if not qualified:
        errors.append("connect_qualification_missing")

    # Loader hygiene: dedicated names only; short names must stay unloaded.
    for forbidden in _FORBIDDEN_MODULE_NAMES:
        mod = sys.modules.get(forbidden)
        if mod is not None and getattr(mod, "__file__", None):
            fpath = str(getattr(mod, "__file__", "") or "")
            if fpath.endswith("app.py") or fpath.endswith("executor.py"):
                errors.append(f"forbidden_sys_modules_pollution:{forbidden}")

    if AGENT_MODULE_NAME == EXECUTOR_MODULE_NAME:
        errors.append("agent_executor_share_module_name")

    evidence = {
        "kind": "v2381_runtime_namespace_safety",
        "complete_module_isolation": False,
        "isolation_model": "dedicated_sys_modules_over_flatten",
        "agent_module": AGENT_MODULE_NAME,
        "executor_module": EXECUTOR_MODULE_NAME,
        "runtime_dir": str(path),
        "qualified_connect": qualified,
        "incompatible_tracked": list(_INCOMPATIBLE),
        "errors": errors,
        "ok": not errors,
    }
    if errors:
        raise RuntimeError("runtime_namespace_unsafe:" + ",".join(errors))
    return evidence
