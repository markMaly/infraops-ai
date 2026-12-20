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


def const_str(node: ast.AST | None) -> str | None:
    """Reconstruct a string constant, including ``"a" + "b"`` concatenations."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = const_str(node.left)
        right = const_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def dynamic_import_target(node: ast.Call) -> str | None:
    """Return reconstructed module path for importlib.import_module / __import__."""
    func = node.func
    is_import_module = (
        isinstance(func, ast.Name) and func.id in {"import_module", "__import__"}
    ) or (isinstance(func, ast.Attribute) and func.attr == "import_module")
    if not is_import_module or not node.args:
        return None
    return const_str(node.args[0])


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
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {
                "__import__",
                "import_module",
            }:
                graph.dynamic_imports.append(f"{mod}:{node.lineno}")
                target = dynamic_import_target(node)
                if target:
                    graph.dynamic_targets.append(f"{mod}:{target}")
                    if target.startswith("resolver.") and target not in known:
                        if not any(k == target or k.startswith(target + ".") for k in known):
                            graph.missing_targets.append(f"{mod}:{target}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "import_module":
                    graph.dynamic_imports.append(f"{mod}:{node.lineno}")
                    target = dynamic_import_target(node)
                    if target:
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
