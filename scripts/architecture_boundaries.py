#!/usr/bin/env python3
"""Repository-wide architecture boundary gate (Phase XXXVII)."""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "resolver"

# Existing phase-named modules remain until their consumers can be migrated.
LEGACY_PHASE_MODULES = frozenset({
    "bootstrap/phase2_wiring.py",
})
# Active historical release tooling retains these exact paths until callers migrate.
LEGACY_OPERATIONAL_MODULES = frozenset({
    "scripts/aud_r2_02_production_image_scan.py",
    "scripts/aud_r4_02_image_evidence_integrity.py",
    "scripts/aud_r4_08_prod_staging_accept.py",
    "scripts/p2h_prod_candidate_smoke.py",
    "scripts/stage-watchdog.py",
    "source/infraops-executor-v24.py",
})
# Exact existing test paths are migration debt. Remove each exception when its
# consumers and historical references have been migrated; never add new tests.
LEGACY_TEST_MODULES = frozenset({
    "tests/test_aud04_codex_generated_runtime.py",
    "tests/test_aud_001_028_remediation.py",
    "tests/test_aud_r2_02_production_image_scan.py",
    "tests/test_aud_r2_03_generated_agent_runtime.py",
    "tests/test_aud_r3_04_exact_artifact.py",
    "tests/test_aud_r3_08_continuous_prod.py",
    "tests/test_aud_r4_02_image_evidence_integrity.py",
    "tests/test_final_release_candidate.py",
    "tests/test_final_release_candidate_playwright.py",
    "tests/test_gp1_mikrotik_final_preflight.py",
    "tests/test_p0_integration_flows.py",
    "tests/test_p1_workflow_flows.py",
    "tests/test_p2_arch001_runtime_di.py",
    "tests/test_p2a_capability_honesty.py",
    "tests/test_p2a_domain_catalog.py",
    "tests/test_p2b_advisory_policy.py",
    "tests/test_p2b_enforcement.py",
    "tests/test_p2c_durable_events.py",
    "tests/test_p2c_infrastructure_events.py",
    "tests/test_p2f_phase2_suite.py",
    "tests/test_p2g_event_bus.py",
    "tests/test_p2g_production_event_bus_wiring.py",
    "tests/test_p2h_generated_runtime_validation.py",
    "tests/test_p2i_operating_mode_fail_closed.py",
    "tests/test_phase21_coverage_gaps.py",
    "tests/test_phase21_crash_restart_boundaries.py",
    "tests/test_phase21_generated_runtime_worker_e2e.py",
    "tests/test_phase21_mode1_runtime_rollback.py",
    "tests/test_phase21_mode2_mode3.py",
    "tests/test_phase21_multi_step_enrollment.py",
    "tests/test_phase21_verified_recovery_e2e.py",
    "tests/test_phase27_audits.py",
    "tests/test_phase28_audits.py",
    "tests/test_phase29_audits.py",
    "tests/test_phase30_audits.py",
    "tests/test_phase31_audits.py",
    "tests/test_phase32_audits.py",
    "tests/test_phase33_audits.py",
    "tests/test_phase34_audits.py",
    "tests/test_phase35_audits.py",
    "tests/test_phase36_architecture.py",
    "tests/test_phase37_bug_hunt.py",
    "tests/test_phase39_release_engineering.py",
})
PROHIBITED_MODULE_NAME = re.compile(
    r"(?:^|_)(?:(?:phase|round|wave|audit|aud)_?r?\d+|r\d+|p\d+[a-z]?|hotfix|temporary|temp|final|fix|workaround)(?:_|$)"
    r"|(?:^|_)new$"
)


def check_dependency_graph() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.dependency_graph import (
        build_dependency_graph,
        classify_layer,
        strongly_connected_components,
    )
    from resolver.architecture.layers import (
        FORBIDDEN_DOMAIN_IMPORTS,
        TEMPORARY_CYCLE_EXCEPTIONS,
        TEMPORARY_WILDCARD_EXCEPTIONS,
        layer_edge_allowed,
    )

    errors: list[str] = []
    graph = build_dependency_graph(ROOT)
    errors.extend(f"parse:{e}" for e in graph.parse_errors)
    errors.extend(f"missing_module:{e}" for e in graph.missing_targets)

    for item in graph.wildcard_imports:
        if item not in TEMPORARY_WILDCARD_EXCEPTIONS:
            errors.append(f"wildcard_import:{item}")

    # Domain third-party / infra imports
    for mod, path in graph.modules.items():
        layer = classify_layer(mod)
        if layer not in {"domain", "architecture"} and not mod.startswith("resolver.domain."):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        # cheap scan via graph edges
        for edge in graph.edges:
            if edge.source != mod:
                continue
            top = edge.target.split(".", 1)[0]
            if top in FORBIDDEN_DOMAIN_IMPORTS:
                errors.append(f"{mod}:forbidden_import:{edge.target}")

    # Layer edges among clean packages
    for edge in graph.edges:
        if not edge.target.startswith("resolver."):
            continue
        # normalize to module path without attribute
        target = edge.target
        if target not in graph.modules:
            # package import — map to package init if present
            pkg = target
            if pkg not in graph.modules:
                continue
            target = pkg
        if not layer_edge_allowed(edge.source, target):
            errors.append(f"layer_violation:{edge.source}->{target}")

    adj = {
        src: {e.target for e in graph.edges if e.source == src and e.target.startswith("resolver.")}
        for src in graph.modules
    }
    # include targets
    for edge in graph.edges:
        if edge.target.startswith("resolver."):
            adj.setdefault(edge.source, set()).add(edge.target)

    cycles = strongly_connected_components(adj)
    for comp in cycles:
        frozen = frozenset(comp)
        if any(frozen <= allowed or frozen == allowed for allowed in TEMPORARY_CYCLE_EXCEPTIONS):
            continue
        # Only fail cycles that touch clean architecture packages (avoid legacy monolith noise).
        if any(classify_layer(m) in {"domain", "application", "infrastructure", "presentation"} for m in comp):
            # Allow if entirely covered by a documented exception subset
            if not any(frozen <= allowed for allowed in TEMPORARY_CYCLE_EXCEPTIONS):
                errors.append("circular_dependency:" + ",".join(comp))
    return errors


def check_freeze() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.production_freeze import production_freeze_snapshot

    snap = production_freeze_snapshot()
    if not snap.freeze_intact:
        return list(snap.blockers) or ["freeze_not_intact"]
    return []


def check_lifecycle() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.remediation_lifecycle import RemediationLifecycleRegistry, lifecycle_snapshot

    reg = RemediationLifecycleRegistry()
    errors = reg.verify_owners()
    if not reg.require_complete():
        errors.append("lifecycle_incomplete")
    snap = lifecycle_snapshot()
    if snap.get("parallel_engine"):
        errors.append("parallel_engine_detected")
    if snap.get("bypasses_safety"):
        errors.append("lifecycle_bypasses_safety:" + ",".join(snap.get("bypasses_safety_evidence") or []))
    return errors


def check_phase_named_modules_removed() -> list[str]:
    sys.path.insert(0, str(ROOT))
    from resolver.architecture.module_map import FORBIDDEN_PRODUCTION_BASENAMES

    errors = []
    for name in sorted(FORBIDDEN_PRODUCTION_BASENAMES):
        path = RESOLVER / f"{name}.py"
        if path.is_file():
            errors.append(f"phase_named_module_present:{name}")
    for path in RESOLVER.rglob("*.py"):
        if "__pycache__" in path.parts or path.name == "module_map.py":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for name in FORBIDDEN_PRODUCTION_BASENAMES:
            if (
                f"from resolver.{name} " in text
                or f"from resolver.{name} import" in text
                or f"from .{name} import" in text
                or f"import resolver.{name}" in text
            ):
                errors.append(f"{path.relative_to(ROOT)}:imports_forbidden:{name}")
    return errors


def check_production_module_names(resolver: Path = RESOLVER) -> list[str]:
    errors = []
    packages: set[Path] = set()
    for path in sorted(resolver.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        relative = path.relative_to(resolver)
        packages.update(parent for parent in relative.parents if parent != Path('.'))
        module = relative.as_posix()
        if module not in LEGACY_PHASE_MODULES and (
            PROHIBITED_MODULE_NAME.search(path.stem)
            or not re.fullmatch(r"[a-z_][a-z0-9_]*", path.stem)
        ):
            errors.append(f"prohibited_production_module_name:{module}")
    for package in sorted(packages):
        if PROHIBITED_MODULE_NAME.search(package.name) or not re.fullmatch(r"[a-z_][a-z0-9_]*", package.name):
            errors.append(f"prohibited_production_package_name:{package.as_posix()}")
    return errors


def check_operational_module_names(root: Path = ROOT) -> list[str]:
    errors = []
    packages: set[Path] = set()
    for directory in ("source", "scripts"):
        base = root / directory
        for path in sorted(base.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            relative = path.relative_to(root)
            name = relative.as_posix()
            packages.update(parent for parent in relative.parents if parent not in (Path('.'), Path(directory)))
            if name not in LEGACY_OPERATIONAL_MODULES and (
                PROHIBITED_MODULE_NAME.search(path.stem)
                or not re.fullmatch(r"[a-z_][a-z0-9_]*", path.stem)
            ):
                errors.append(f"prohibited_operational_module_name:{name}")
    for package in sorted(packages):
        if PROHIBITED_MODULE_NAME.search(package.name) or not re.fullmatch(r"[a-z_][a-z0-9_]*", package.name):
            errors.append(f"prohibited_operational_package_name:{package.as_posix()}")
    return errors


def check_test_module_names(root: Path = ROOT) -> list[str]:
    errors = []
    packages: set[Path] = set()
    for path in sorted((root / "tests").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        relative = path.relative_to(root)
        packages.update(parent for parent in relative.parents if parent not in (Path('.'), Path('tests')))
        if relative.as_posix() not in LEGACY_TEST_MODULES and (
            PROHIBITED_MODULE_NAME.search(path.stem)
            or not re.fullmatch(r"[a-z_][a-z0-9_]*", path.stem)
        ):
            errors.append(f"prohibited_test_module_name:{relative.as_posix()}")
    for package in sorted(packages):
        if PROHIBITED_MODULE_NAME.search(package.name) or not re.fullmatch(r"[a-z_][a-z0-9_]*", package.name):
            errors.append(f"prohibited_test_package_name:{package.as_posix()}")
    return errors


def check_provider_ownership(resolver: Path = RESOLVER) -> list[str]:
    owners = {
        "HttpProviderTransport": "infrastructure/transports/provider_http.py",
        "ProviderTransportConfig": "infrastructure/transports/provider_http.py",
        "ProviderTransportError": "infrastructure/transports/provider_http.py",
        "ProviderResponse": "domain/contracts/provider_inference.py",
        "normalize_provider_usage": "domain/contracts/provider_inference.py",
        "classify_provider_error": "domain/contracts/provider_inference.py",
    }
    found = {name: [] for name in owners}
    errors = []
    for path in sorted(resolver.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        relative = path.relative_to(resolver).as_posix()
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeError) as exc:
            errors.append(f"provider_ownership_parse_error:{relative}:{exc}")
            continue
        for node in tree.body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in found:
                found[node.name].append(relative)
    for name, owner in owners.items():
        if found[name] != [owner]:
            errors.append(f"provider_ownership:{name}:expected={owner}:found={','.join(found[name])}")
    return errors


DOC_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
CHECKED_DOC_DIRS = ("architecture", "operations", "development", "monitoring")


def check_documentation_names(root: Path = ROOT) -> list[str]:
    """New subject docs use lowercase kebab-case. Historical release records stay baselined."""
    errors = []
    docs = root / "docs"
    for directory in CHECKED_DOC_DIRS:
        base = docs / directory
        if not base.is_dir():
            continue
        for path in sorted(base.glob("*.md")):
            if path.name == "README.md":
                continue
            if path.name in {"ARCHITECTURE.md", "MODULE_CONSOLIDATION.md", "SQLITE_TOCTOU_AUDIT.md", "RUNTIME_INTEGRATION_MATRIX.md"}:
                continue
            if not DOC_NAME.fullmatch(path.name):
                errors.append(f"prohibited_documentation_name:{path.relative_to(root).as_posix()}")
    return errors


def check_documentation_links(root: Path = ROOT) -> list[str]:
    errors = []
    docs = root / "docs"
    link = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    for path in [docs / "README.md", *(docs / name for name in CHECKED_DOC_DIRS)]:
        files = [path] if path.is_file() else sorted(path.glob("*.md")) if path.is_dir() else []
        for doc in files:
            text = doc.read_text(encoding="utf-8", errors="ignore")
            for target in link.findall(text):
                if target.startswith(("http://", "https://", "#")):
                    continue
                resolved = (doc.parent / target.split("#", 1)[0]).resolve()
                if not resolved.exists():
                    errors.append(f"broken_documentation_link:{doc.relative_to(root).as_posix()}:{target}")
    agents = root / "AGENTS.md"
    if agents.is_file():
        for target in link.findall(agents.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "#")):
                continue
            if not (root / target).exists():
                errors.append(f"broken_documentation_link:AGENTS.md:{target}")
    return errors


def main() -> int:
    errors: list[str] = []
    errors.extend(check_dependency_graph())
    errors.extend(check_freeze())
    errors.extend(check_lifecycle())
    errors.extend(check_phase_named_modules_removed())
    errors.extend(check_production_module_names())
    errors.extend(check_operational_module_names())
    errors.extend(check_test_module_names())
    errors.extend(check_provider_ownership())
    errors.extend(check_documentation_names())
    errors.extend(check_documentation_links())
    # de-dupe preserve order
    seen = set()
    uniq = []
    for err in errors:
        if err not in seen:
            seen.add(err)
            uniq.append(err)
    if uniq:
        print("ARCHITECTURE_BOUNDARY_FAIL")
        for err in uniq:
            print(err)
        return 1
    print("ARCHITECTURE_BOUNDARY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
