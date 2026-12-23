"""Repository-wide Python dependency graph for architecture boundaries."""
from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class ImportEdge:
    source: str
    target: str
    lineno: int
    kind: str  # absolute | relative | wildcard | dynamic


@dataclass
class DependencyGraph:
    modules: dict[str, Path] = field(default_factory=dict)
    edges: list[ImportEdge] = field(default_factory=list)
    missing_targets: list[str] = field(default_factory=list)
    wildcard_imports: list[str] = field(default_factory=list)
    dynamic_imports: list[str] = field(default_factory=list)
    # Statically reconstructed importlib/__import__ targets: "source:target"
    dynamic_targets: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    def adjacency(self) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = defaultdict(set)
        for edge in self.edges:
            adj[edge.source].add(edge.target)
        return adj


def module_name_for_path(root: Path, path: Path) -> str:
    rel = path.relative_to(root)
    parts = list(rel.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
    else:
        parts[-1] = Path(parts[-1]).stem
    return ".".join(parts)


def discover_modules(root: Path, *, package_prefixes: tuple[str, ...] = ("resolver",)) -> dict[str, Path]:
    modules: dict[str, Path] = {}
    for prefix in package_prefixes:
        base = root / prefix.replace(".", "/")
        if not base.exists():
            continue
        for path in base.rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            modules[module_name_for_path(root, path)] = path
    return modules


def const_str(node: ast.AST | None, env: dict[str, str] | None = None) -> str | None:
    """Reconstruct a string constant, including concat, f-strings, and bound names."""
    values = const_str_candidates(node, env)
    return values[0] if len(values) == 1 else None


def const_str_candidates(
    node: ast.AST | None, env: dict[str, str] | None = None
) -> list[str]:
    """Return reconstructable string values for a dynamic-import argument."""
    if node is None:
        return []
    env = env or {}
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Name) and node.id in env:
        return [env[node.id]]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = const_str_candidates(node.left, env)
        right = const_str_candidates(node.right, env)
        if len(left) == 1 and len(right) == 1:
            return [left[0] + right[0]]
        return []
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                piece = const_str_candidates(value.value, env)
                if len(piece) != 1:
                    return []
                parts.append(piece[0])
            else:
                return []
        return ["".join(parts)]
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        found: list[str] = []
        for value in node.values:
            found.extend(const_str_candidates(value, env))
        # Preserve order, drop duplicates.
        return list(dict.fromkeys(found))
    return []


def _is_getattr_import_module(func: ast.AST) -> bool:
    if not isinstance(func, ast.Call):
        return False
    callee = func.func
    if not (isinstance(callee, ast.Name) and callee.id == "getattr"):
        return False
    if len(func.args) < 2:
        return False
    attr = const_str(func.args[1])
    return attr == "import_module"


def is_dynamic_loader_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name) and func.id in {"import_module", "__import__"}:
        return True
    if isinstance(func, ast.Attribute) and func.attr == "import_module":
        return True
    return _is_getattr_import_module(func)


def dynamic_import_target(
    node: ast.Call, env: dict[str, str] | None = None
) -> str | None:
    """Return reconstructed module path for importlib.import_module / __import__."""
    targets = dynamic_import_targets(node, env)
    return targets[0] if len(targets) == 1 else None


def dynamic_import_targets(
    node: ast.Call, env: dict[str, str] | None = None
) -> list[str]:
    if not is_dynamic_loader_call(node) or not node.args:
        return []
    return const_str_candidates(node.args[0], env)


def collect_const_env(tree: ast.AST) -> dict[str, str]:
    """Collect simple name → reconstructed string bindings."""
    env: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                value = const_str(node.value, env)
                if value is not None:
                    env[target.id] = value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                value = const_str(node.value, env)
                if value is not None:
                    env[node.target.id] = value
    return env


def _resolve_relative(module: str, level: int, target: str | None, path: Path, root: Path) -> str:
    parts = module.split(".")
    # package vs module file
    if path.name != "__init__.py":
        parts = parts[:-1]
    if level > len(parts) + 1:
        raise ValueError(f"relative_import_escapes_package:{module}")
    parent = parts[: len(parts) - (level - 1)] if level >= 1 else parts
    if target:
        return ".".join(parent + target.split(".")) if parent else target
    return ".".join(parent)


def build_dependency_graph(root: Path) -> DependencyGraph:
    graph = DependencyGraph(modules=discover_modules(root))
    known = set(graph.modules)
    for mod, path in sorted(graph.modules.items()):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as exc:
            graph.parse_errors.append(f"{mod}:syntax:{exc}")
            continue
        env = collect_const_env(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target = alias.name
                    graph.edges.append(ImportEdge(mod, target, node.lineno, "absolute"))
                    if target.startswith("resolver.") and target not in known:
                        # allow importing packages when submodule exists
                        if not any(k == target or k.startswith(target + ".") for k in known):
                            graph.missing_targets.append(f"{mod}:{target}")
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    try:
                        target = _resolve_relative(mod, node.level, node.module, path, root)
                    except ValueError as exc:
                        graph.parse_errors.append(f"{mod}:{exc}")
                        continue
                    kind = "relative"
                else:
                    target = node.module or ""
                    kind = "absolute"
                if any(a.name == "*" for a in node.names):
                    graph.wildcard_imports.append(f"{mod}:{target}")
                    kind = "wildcard"
                if target:
                    graph.edges.append(ImportEdge(mod, target, node.lineno, kind))
                    if target.startswith("resolver.") and target not in known:
                        if not any(k == target or k.startswith(target + ".") for k in known):
                            graph.missing_targets.append(f"{mod}:{target}")
            elif isinstance(node, ast.Call) and is_dynamic_loader_call(node):
                graph.dynamic_imports.append(f"{mod}:{node.lineno}")
                for target in dynamic_import_targets(node, env):
                    graph.dynamic_targets.append(f"{mod}:{target}")
                    if target.startswith("resolver.") and target not in known:
                        if not any(k == target or k.startswith(target + ".") for k in known):
                            graph.missing_targets.append(f"{mod}:{target}")
    return graph


def strongly_connected_components(adj: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan SCC; returns components with size > 1 (cycles) or self-loops."""
    index = 0
    stack: list[str] = []
    onstack: set[str] = set()
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    result: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = index
        lowlink[v] = index
        index += 1
        stack.append(v)
        onstack.add(v)
        for w in adj.get(v, ()):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in onstack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                onstack.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1 or (len(comp) == 1 and comp[0] in adj.get(comp[0], ())):
                result.append(sorted(comp))

    nodes = set(adj) | {t for targets in adj.values() for t in targets}
    for node in sorted(nodes):
        if node not in indices and node.startswith("resolver."):
            strongconnect(node)
    return result


def classify_layer(module: str) -> str:
    if module.startswith("resolver.domain."):
        return "domain"
    if module.startswith("resolver.application."):
        return "application"
    if module.startswith("resolver.infrastructure."):
        return "infrastructure"
    if module.startswith("resolver.presentation."):
        return "presentation"
    if module.startswith("resolver.bootstrap"):
        return "bootstrap"
    if module.startswith("resolver.configuration"):
        return "configuration"
    if module.startswith("resolver.architecture."):
        return "architecture"
    return "legacy"
