"""Load V2.38.1 generated runtime modules for package-native remount.

Honest scope (FIX-102 / FIX-110 / FIX-113 / FIX-114):
  This loader does **not** provide complete package-level module isolation.
  It loads the upgrade-chain flattened ``app.py`` / ``executor.py`` into
  **dedicated** ``sys.modules`` names so remount entrypoints can expose full
  JARVIS UI/API/workers/executor ops without placeholder facades.

  Every discovered duplicate symbol must be explicitly classified. Unknown
  divergent collisions fail CI (not soft inventory). Import aliases,
  cross-category collisions, mutable global replacements, and conditional
  top-level definitions are audited in both artifacts.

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

_INCOMPATIBLE_AGENT = ("_connect", "_claim", "_env_int", "_finite", "normalize_mac")
_REQUIRED_QUALIFIED_CONNECT = (
    "_operator_config_connect",
    "_hybrid_ai_connect",
    "_grafana_sync_connect",
)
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
# Explicitly reviewed tip-shadow allowlist (last-wins intentional).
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
_CLASSIFICATION = (
    "incompatible_resolved_absent",
    "incompatible_divergent",
    "security_identical",
    "security_divergent",
    "tip_shadow_reviewed",
    "reviewed_divergent",
    "reviewed_hash_drift",
    "reviewed_missing_hash_pin",
    "body_identical_reviewed",
    "unknown_divergent",
    "cross_category",
    "import_alias_conflict",
    "import_package_rebind_reviewed",
    "mutable_global_replacement",
    "conditional_top_level",
)
_CLASSIFICATION_PATH = (
    Path(__file__).resolve().parents[2] / "docs" / "v2381" / "namespace-collision-classifications.json"
)


def _load_collision_registry() -> dict:
    import json

    if not _CLASSIFICATION_PATH.is_file():
        return {}
    return json.loads(_CLASSIFICATION_PATH.read_text(encoding="utf-8"))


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
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _rebind_package_access(mod: ModuleType) -> None:
    """Prefer package CF Access / SSO (JWKS_FILE lab override) over flatten embeds.

    Flatten tip artifacts predate ``JARVIS_CF_ACCESS_JWKS_FILE``. Remount E2E and
    Playwright rely on that lab override; rebind package implementations into the
    loaded flatten module so Access JWT verification stays fail-closed but
    CI-testable without live Cloudflare.
    """
    from resolver import access_sso as sso
    from resolver import cloudflare_access as ca

    mapping = {
        "fetch_access_jwks": ca.fetch_access_jwks,
        "verify_access_jwt": ca.verify_access_jwt,
        "cloudflare_access_authorized": ca.cloudflare_access_authorized,
        "origin_access_gate": ca.origin_access_gate,
        "origin_access_deny_reason": ca.origin_access_deny_reason,
        "access_enforced": ca.access_enforced,
        "access_required": ca.access_required,
        "access_misconfigured": ca.access_misconfigured,
        "access_sso_session_payload": sso.access_sso_session_payload,
        "verify_access_claims": sso.verify_access_claims,
        "extract_access_jwt": sso.extract_access_jwt,
        "enrolled_role_for_claims": sso.enrolled_role_for_claims,
        "load_access_enrollment_map": sso.load_access_enrollment_map,
        "matched_enrollment_roles": sso.matched_enrollment_roles,
        "access_session_username": sso.access_session_username,
        "access_display_identity": sso.access_display_identity,
        "classify_access_mfa": sso.classify_access_mfa,
        "is_access_service_token": sso.is_access_service_token,
        "enrollment_roles_conflict": sso.enrollment_roles_conflict,
        "access_logout_url": sso.access_logout_url,
    }
    for name, fn in mapping.items():
        if hasattr(mod, name):
            setattr(mod, name, fn)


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
        _rebind_package_access(_AGENT)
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


def _name_from_target(target: ast.AST) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    return None


def _audit_artifact(source: str, *, label: str) -> dict:
    """Full top-level symbol audit for one flattened artifact."""
    tree = ast.parse(source)
    functions: dict[str, list[ast.AST]] = {}
    classes: dict[str, list[ast.AST]] = {}
    constants: dict[str, list[ast.AST]] = {}
    mutable_globals: dict[str, list[ast.AST]] = {}
    imports: list[dict] = []
    import_bound: dict[str, list[dict]] = {}
    conditional_defs: list[dict] = []

    def _record_def(node: ast.AST, *, conditional: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, []).append(node)
            if conditional:
                conditional_defs.append(
                    {"kind": "function", "name": node.name, "lineno": getattr(node, "lineno", None)}
                )
        elif isinstance(node, ast.ClassDef):
            classes.setdefault(node.name, []).append(node)
            if conditional:
                conditional_defs.append(
                    {"kind": "class", "name": node.name, "lineno": getattr(node, "lineno", None)}
                )
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                name = _name_from_target(target)
                if not name:
                    continue
                if name.isupper() or (name.startswith("__") and name.endswith("__")):
                    constants.setdefault(name, []).append(node)
                else:
                    mutable_globals.setdefault(name, []).append(node)
                if conditional:
                    conditional_defs.append(
                        {"kind": "assign", "name": name, "lineno": getattr(node, "lineno", None)}
                    )
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            name = node.target.id
            if name.isupper():
                constants.setdefault(name, []).append(node)
            else:
                mutable_globals.setdefault(name, []).append(node)
            if conditional:
                conditional_defs.append(
                    {"kind": "annassign", "name": name, "lineno": getattr(node, "lineno", None)}
                )
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            _record_import(node, conditional=conditional)

    def _record_import(node: ast.AST, *, conditional: bool) -> None:
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                row = {
                    "kind": "import",
                    "module": alias.name,
                    "bound": bound,
                    "asname": alias.asname,
                    "lineno": getattr(node, "lineno", None),
                    "conditional": conditional,
                }
                imports.append(row)
                import_bound.setdefault(bound, []).append(row)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound = alias.asname or alias.name
                row = {
                    "kind": "from",
                    "module": node.module,
                    "name": alias.name,
                    "bound": bound,
                    "asname": alias.asname,
                    "lineno": getattr(node, "lineno", None),
                    "conditional": conditional,
                }
                imports.append(row)
                import_bound.setdefault(bound, []).append(row)

    def _walk_conditional(nodes: list[ast.AST]) -> None:
        for node in nodes:
            if isinstance(node, (ast.If, ast.Try)):
                bodies = []
                if isinstance(node, ast.If):
                    bodies.extend(node.body)
                    bodies.extend(node.orelse)
                else:
                    bodies.extend(node.body)
                    for handler in node.handlers:
                        bodies.extend(handler.body)
                    bodies.extend(node.orelse)
                    bodies.extend(node.finalbody)
                for child in bodies:
                    if isinstance(
                        child,
                        (
                            ast.FunctionDef,
                            ast.AsyncFunctionDef,
                            ast.ClassDef,
                            ast.Assign,
                            ast.AnnAssign,
                            ast.Import,
                            ast.ImportFrom,
                        ),
                    ):
                        _record_def(child, conditional=True)
                    elif isinstance(child, (ast.If, ast.Try)):
                        _walk_conditional([child])

    for node in tree.body:
        if isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
                ast.Assign,
                ast.AnnAssign,
                ast.Import,
                ast.ImportFrom,
            ),
        ):
            _record_def(node, conditional=False)
        elif isinstance(node, (ast.If, ast.Try)):
            _walk_conditional([node])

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
        "import_bound": {k: v for k, v in sorted(import_bound.items()) if len(v) > 1 or True},
        "conditional_defs": conditional_defs,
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
            "import_bound": import_bound,
        },
    }


def _pin_hashes(registry: dict, label: str, kind: str, name: str) -> set[str] | None:
    """Return pinned semantic hashes for kind:name, or None if unpinned."""
    pins = ((registry.get("semantic_pins") or {}).get(label) or {}).get(f"{kind}:{name}")
    if not isinstance(pins, dict):
        return None
    raw = pins.get("semantic_hashes")
    if not isinstance(raw, list) or not raw:
        return None
    return {str(h) for h in raw}


def _apply_reviewed_pin(
    *,
    entry: dict,
    errors: list[str],
    label: str,
    kind: str,
    name: str,
    sem: set[str],
    registry: dict,
    reviewed_class: str,
) -> str:
    """FIX-118: reviewed/tip-shadow approval requires exact semantic AST hash pin match."""
    expected = _pin_hashes(registry, label, kind, name)
    entry["semantic_hashes"] = sorted(sem)
    if expected is None:
        entry["classification"] = "reviewed_missing_hash_pin"
        errors.append(f"reviewed_missing_hash_pin:{label}:{kind}:{name}")
        return entry["classification"]
    if sem != expected:
        entry["classification"] = "reviewed_hash_drift"
        entry["expected_semantic_hashes"] = sorted(expected)
        errors.append(f"reviewed_hash_drift:{label}:{kind}:{name}")
        return entry["classification"]
    entry["classification"] = reviewed_class
    return reviewed_class


def _classify_multi_defs(
    *,
    label: str,
    source: str,
    audit: dict,
    errors: list[str],
    classifications: list[dict],
    registry: dict,
) -> None:
    """FIX-113/118: classify every duplicate; unknown/hash-drift → hard fail."""
    tip = set(registry.get("tip_shadow_functions") or list(_CHAIN_TIP_SHADOWS))
    reviewed_fn = set((registry.get("reviewed_divergent_functions") or {}).get(label) or [])
    reviewed_const = set((registry.get("reviewed_divergent_constants") or {}).get(label) or [])
    for kind in ("functions", "classes", "constants", "mutable_globals"):
        bucket: dict[str, list[ast.AST]] = audit["_buckets"][kind]
        for name, copies in sorted(bucket.items()):
            if len(copies) <= 1:
                continue
            sem = {_semantic_body_hash(n) for n in copies}
            identical = len(sem) == 1
            entry = {
                "artifact": label,
                "kind": kind,
                "name": name,
                "count": len(copies),
                "body_identical": identical,
            }
            if label == "agent" and name in _INCOMPATIBLE_AGENT:
                if identical:
                    entry["classification"] = "incompatible_body_identical_unresolved"
                    classifications.append(entry)
                else:
                    entry["classification"] = "incompatible_divergent"
                    classifications.append(entry)
                    errors.append(f"incompatible_divergent:{label}:{name}:count={len(copies)}")
                continue
            if name in _SECURITY_KICKOFF:
                if identical:
                    entry["classification"] = "security_identical"
                    classifications.append(entry)
                else:
                    entry["classification"] = "security_divergent"
                    classifications.append(entry)
                    errors.append(f"security_divergent:{label}:{name}")
                continue
            if label == "agent" and name in tip and kind == "functions":
                _apply_reviewed_pin(
                    entry=entry,
                    errors=errors,
                    label=label,
                    kind=kind,
                    name=name,
                    sem=sem,
                    registry=registry,
                    reviewed_class="tip_shadow_reviewed",
                )
                classifications.append(entry)
                continue
            if identical:
                entry["classification"] = "body_identical_reviewed"
                classifications.append(entry)
                continue
            if kind == "functions" and name in reviewed_fn:
                _apply_reviewed_pin(
                    entry=entry,
                    errors=errors,
                    label=label,
                    kind=kind,
                    name=name,
                    sem=sem,
                    registry=registry,
                    reviewed_class="reviewed_divergent",
                )
                classifications.append(entry)
                continue
            if kind == "constants" and name in reviewed_const:
                _apply_reviewed_pin(
                    entry=entry,
                    errors=errors,
                    label=label,
                    kind=kind,
                    name=name,
                    sem=sem,
                    registry=registry,
                    reviewed_class="reviewed_divergent",
                )
                classifications.append(entry)
                continue
            entry["classification"] = "unknown_divergent"
            classifications.append(entry)
            errors.append(f"unknown_divergent:{label}:{kind}:{name}:count={len(copies)}")


def _audit_imports_and_cross_category(
    *,
    label: str,
    audit: dict,
    errors: list[str],
    classifications: list[dict],
    registry: dict,
) -> None:
    """FIX-114: import aliases, cross-category, mutable replacements, conditionals."""
    buckets = audit["_buckets"]
    funcs = set(buckets["functions"])
    classes = set(buckets["classes"])
    constants = set(buckets["constants"])
    mutables = set(buckets["mutable_globals"])
    import_bound: dict[str, list[dict]] = buckets["import_bound"]
    package_roots = set(registry.get("reviewed_import_package_roots") or ["urllib"])
    reviewed_cross = set((registry.get("reviewed_cross_category") or {}).get(label) or [])
    tip = set(registry.get("tip_shadow_functions") or list(_CHAIN_TIP_SHADOWS))
    reviewed_fn = set((registry.get("reviewed_divergent_functions") or {}).get(label) or [])
    reviewed_const = set((registry.get("reviewed_divergent_constants") or {}).get(label) or [])

    for bound, rows in sorted(import_bound.items()):
        # Explicit as-alias conflicts only, or distinct top-level packages.
        modules = []
        for row in rows:
            mod = row.get("module") or ""
            if row.get("kind") == "import":
                modules.append(str(mod).split(".")[0])
            else:
                # from X import Y [as Z] — bound is Y/Z, conflict if same bound from different sources
                modules.append(f"{mod}:{row.get('name')}")
        uniq = set(modules)
        if len(rows) > 1 and len(uniq) > 1:
            roots = {m.split(":")[0].split(".")[0] for m in uniq}
            if len(roots) == 1 and next(iter(roots)) in package_roots and all(
                row.get("kind") == "import" and not row.get("asname") for row in rows
            ):
                classifications.append(
                    {
                        "artifact": label,
                        "kind": "import",
                        "name": bound,
                        "count": len(rows),
                        "classification": "import_package_rebind_reviewed",
                    }
                )
            else:
                # from-import rebinds of the same name (e.g. urlsplit) are identical origins OK;
                # only fail when sources differ.
                from_names = {
                    (row.get("module"), row.get("name"), row.get("asname"))
                    for row in rows
                    if row.get("kind") == "from"
                }
                import_aliases = [row for row in rows if row.get("asname")]
                if import_aliases or (from_names and len(from_names) > 1):
                    classifications.append(
                        {
                            "artifact": label,
                            "kind": "import",
                            "name": bound,
                            "count": len(rows),
                            "classification": "import_alias_conflict",
                        }
                    )
                    errors.append(f"import_alias_conflict:{label}:{bound}")

        # Import binding colliding with a defined function/class (not stdlib re-imports).
        if bound in funcs or bound in classes:
            classifications.append(
                {
                    "artifact": label,
                    "kind": "import_cross_def",
                    "name": bound,
                    "classification": "import_alias_conflict",
                }
            )
            errors.append(f"import_cross_def_collision:{label}:{bound}")

    # Cross-category: function+class is always hard; function+mutable may be reviewed.
    for name in sorted(
        (funcs & classes)
        | (funcs & constants)
        | (classes & constants)
        | (funcs & mutables)
        | (classes & mutables)
    ):
        cats = []
        if name in funcs:
            cats.append("functions")
        if name in classes:
            cats.append("classes")
        if name in constants:
            cats.append("constants")
        if name in mutables and name not in constants:
            cats.append("mutable_globals")
        if len(cats) < 2:
            continue
        entry = {
            "artifact": label,
            "kind": "cross_category",
            "name": name,
            "categories": cats,
        }
        if name in reviewed_cross:
            # FIX-118: each participating category must be hash-pinned.
            pin_ok = True
            pinned: dict[str, list[str]] = {}
            for cat in cats:
                copies = buckets.get(cat, {}).get(name) or []
                sem = {_semantic_body_hash(n) for n in copies}
                expected = _pin_hashes(registry, label, cat, name)
                pinned[cat] = sorted(sem)
                if expected is None:
                    pin_ok = False
                    errors.append(f"reviewed_missing_hash_pin:{label}:{cat}:{name}")
                elif sem != expected:
                    pin_ok = False
                    errors.append(f"reviewed_hash_drift:{label}:{cat}:{name}")
            entry["semantic_hashes_by_category"] = pinned
            if pin_ok:
                entry["classification"] = "reviewed_divergent"
            else:
                entry["classification"] = "reviewed_hash_drift"
            classifications.append(entry)
            continue
        entry["classification"] = "cross_category"
        classifications.append(entry)
        errors.append(f"cross_category_collision:{label}:{name}:{'+'.join(cats)}")

    for name, copies in sorted(buckets["mutable_globals"].items()):
        if len(copies) <= 1:
            continue
        sem = {_semantic_body_hash(n) for n in copies}
        if len(sem) > 1:
            classifications.append(
                {
                    "artifact": label,
                    "kind": "mutable_globals",
                    "name": name,
                    "count": len(copies),
                    "classification": "mutable_global_replacement",
                }
            )
            errors.append(f"mutable_global_replacement:{label}:{name}:count={len(copies)}")

    seen_cond = {(row["kind"], row["name"]) for row in audit.get("conditional_defs") or []}
    for kind_name, name in sorted(seen_cond):
        classifications.append(
            {
                "artifact": label,
                "kind": "conditional_top_level",
                "name": name,
                "def_kind": kind_name,
                "classification": "conditional_top_level",
            }
        )
        bucket_key = {
            "function": "functions",
            "class": "classes",
            "assign": "mutable_globals",
            "annassign": "mutable_globals",
        }.get(kind_name)
        if not bucket_key:
            continue
        if name in tip or name in reviewed_fn or name in reviewed_const:
            continue
        copies = buckets.get(bucket_key, {}).get(name) or []
        if len(copies) > 1:
            sem = {_semantic_body_hash(n) for n in copies}
            if len(sem) > 1:
                errors.append(f"conditional_top_level_divergent:{label}:{name}")


def assert_runtime_namespace_safety(directory: Path | None = None) -> dict:
    """Audit agent + executor; classify every collision; refuse unknown divergents.

    FIX-113/114: all three qualified DB connectors required; import/cross-category/
    mutable/conditional collisions audited in both artifacts.
    """
    path = directory or ensure_runtime_materialized()
    registry = _load_collision_registry()
    if not registry:
        raise RuntimeError("namespace_collision_classifications_missing")
    if not isinstance(registry.get("semantic_pins"), dict) or not registry["semantic_pins"]:
        raise RuntimeError("namespace_collision_semantic_pins_missing")
    agent_src = (path / "app.py").read_text(encoding="utf-8")
    exec_src = (path / "executor.py").read_text(encoding="utf-8")
    agent_audit = _audit_artifact(agent_src, label="agent")
    exec_audit = _audit_artifact(exec_src, label="executor")
    errors: list[str] = []
    classifications: list[dict] = []

    agent_funcs: dict[str, list[ast.AST]] = agent_audit["_buckets"]["functions"]

    # FIX-113: require ALL three qualified connectors.
    qualified = [n for n in _REQUIRED_QUALIFIED_CONNECT if n in agent_funcs]
    missing_qualified = [n for n in _REQUIRED_QUALIFIED_CONNECT if n not in agent_funcs]
    if missing_qualified:
        errors.append("connect_qualification_incomplete:" + ",".join(missing_qualified))
    if len(qualified) != 3:
        errors.append(f"connect_qualification_count:{len(qualified)}")
    if len(agent_funcs.get("_connect") or []) > 1:
        errors.append("connect_still_multi_def")

    for name in _INCOMPATIBLE_AGENT:
        copies = agent_funcs.get(name) or []
        if len(copies) > 1:
            hashes = {_body_hash(agent_src, n) for n in copies}
            if len(hashes) > 1:
                errors.append(f"incompatible_divergent:agent:{name}:count={len(copies)}")

    _classify_multi_defs(
        label="agent",
        source=agent_src,
        audit=agent_audit,
        errors=errors,
        classifications=classifications,
        registry=registry,
    )
    _classify_multi_defs(
        label="executor",
        source=exec_src,
        audit=exec_audit,
        errors=errors,
        classifications=classifications,
        registry=registry,
    )
    _audit_imports_and_cross_category(
        label="agent",
        audit=agent_audit,
        errors=errors,
        classifications=classifications,
        registry=registry,
    )
    _audit_imports_and_cross_category(
        label="executor",
        audit=exec_audit,
        errors=errors,
        classifications=classifications,
        registry=registry,
    )

    # Loader hygiene.
    for forbidden in _FORBIDDEN_MODULE_NAMES:
        mod = sys.modules.get(forbidden)
        if mod is not None and getattr(mod, "__file__", None):
            fpath = str(getattr(mod, "__file__", "") or "")
            if fpath.endswith("app.py") or fpath.endswith("executor.py"):
                errors.append(f"forbidden_sys_modules_pollution:{forbidden}")

    if AGENT_MODULE_NAME == EXECUTOR_MODULE_NAME:
        errors.append("agent_executor_share_module_name")

    # Deduplicate errors while preserving order.
    deduped: list[str] = []
    seen_err: set[str] = set()
    for err in errors:
        if err not in seen_err:
            seen_err.add(err)
            deduped.append(err)
    errors = deduped

    def _public(audit: dict) -> dict:
        out = {k: v for k, v in audit.items() if k != "_buckets"}
        # Shrink import_bound in public evidence.
        bound = out.get("import_bound") or {}
        out["import_bound_conflicts"] = {
            k: v for k, v in bound.items() if isinstance(v, list) and len(v) > 1
        }
        out.pop("import_bound", None)
        return out

    # Ensure every multi-def was classified (no silent soft inventory).
    expected_multi = 0
    for audit in (agent_audit, exec_audit):
        for kind in ("functions", "classes", "constants", "mutable_globals"):
            expected_multi += len(audit.get(f"multi_def_{kind}") or {})
    classified_multi = sum(
        1
        for row in classifications
        if row.get("kind") in ("functions", "classes", "constants", "mutable_globals")
        and int(row.get("count") or 0) > 1
    )
    if classified_multi < expected_multi:
        errors.append(
            f"unclassified_multi_defs:expected={expected_multi}:classified={classified_multi}"
        )

    evidence = {
        "kind": "v2381_runtime_namespace_safety",
        "complete_module_isolation": False,
        "isolation_model": "dedicated_sys_modules_over_flatten",
        "agent_module": AGENT_MODULE_NAME,
        "executor_module": EXECUTOR_MODULE_NAME,
        "runtime_dir": str(path),
        "qualified_connect": qualified,
        "required_qualified_connect": list(_REQUIRED_QUALIFIED_CONNECT),
        "incompatible_tracked": list(_INCOMPATIBLE_AGENT),
        "security_kickoff_tracked": list(_SECURITY_KICKOFF),
        "tip_shadows_reviewed": sorted(registry.get("tip_shadow_functions") or _CHAIN_TIP_SHADOWS),
        "classification_registry": str(_CLASSIFICATION_PATH.relative_to(Path(__file__).resolve().parents[2])),
        "classifications": classifications,
        "classification_policy": list(_CLASSIFICATION),
        "agent_audit": _public(agent_audit),
        "executor_audit": _public(exec_audit),
        "executor_symbols_analyzed": True,
        "unknown_divergent_fails_ci": True,
        "reviewed_hash_pins_required": True,  # FIX-118
        "soft": [],  # FIX-113: no soft-only inventory for unknown collisions
        "errors": errors,
        "ok": not errors,
    }
    if errors:
        raise RuntimeError("runtime_namespace_unsafe:" + ",".join(errors))
    return evidence
