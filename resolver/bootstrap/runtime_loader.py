"""Load full V2.38.1 generated runtime modules for package-native remount.

The remount entrypoints stay import-safe; HTTP / propose.sock only start from
``agent_main`` / ``executor_main``. Generated ``app.py`` / ``executor.py`` carry the
complete JARVIS UI, workers, and executor ops — not simplified placeholders.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import threading
from pathlib import Path
from types import ModuleType

_LOCK = threading.RLock()
_AGENT: ModuleType | None = None
_EXECUTOR: ModuleType | None = None


def runtime_dir() -> Path:
    configured = (os.environ.get("INFRAOPS_V2381_RUNTIME_DIR") or "").strip()
    if configured:
        return Path(configured)
    # Remount image default; local/CI materialize path.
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
    # Generate on demand (CI/dev). Never touches Exact f98a2ed9.
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root))
    from scripts.v2381_materialize_runtime import materialize

    materialize(path)
    return path


def _load_module(name: str, file_path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"runtime_load_failed:{name}")
    mod = importlib.util.module_from_spec(spec)
    # Register before exec so intra-module refs resolve.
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
        _AGENT = _load_module("infraops_v2381_agent_runtime", app)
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
        _EXECUTOR = _load_module("infraops_v2381_executor_runtime", path)
        return _EXECUTOR


def reset_runtime_caches() -> None:
    """Test helper — drop cached modules."""
    global _AGENT, _EXECUTOR
    with _LOCK:
        for name in ("infraops_v2381_agent_runtime", "infraops_v2381_executor_runtime"):
            sys.modules.pop(name, None)
        _AGENT = None
        _EXECUTOR = None
