#!/usr/bin/env python3
"""Stage V2.36: embed Phase VII/VIII safety modules into production agent/executor.

Ensures recovery_authority and execution_admission exist in flattened production
binaries so authorize_transport_write / claim_execution resolve at runtime.
"""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("Missing or ambiguous upgrade anchor: " + old[:80])
    return source.replace(old, new, 1)


def flatten_module(block):
    """Drop package-relative imports, including multi-line ``from .x import (`` blocks."""
    out = []
    skipping_import = False
    for line in block.splitlines():
        stripped = line.lstrip()
        if skipping_import:
            if ")" in stripped:
                skipping_import = False
            continue
        if stripped.startswith("from __future__"):
            continue
        if stripped.startswith("from ."):
            indent = line[: len(line) - len(stripped)]
            if "(" in stripped and ")" not in stripped:
                skipping_import = True
            if indent:
                out.append(indent + "pass  # flattened package import")
            continue
        out.append(line)
    return "\n".join(out)


def _load(name):
    path = ROOT / "resolver" / (name + ".py")
    if not path.is_file():
        raise FileNotFoundError(name)
    return flatten_module(path.read_text(encoding="utf-8"))


def _write_path_modules():
    """Always re-embed tip modules so later defs shadow stale flattened copies."""
    return "\n".join(
        (
            _load("recovery_authority"),
            _load("execution_admission"),
            _load("production_device_adapters"),
            _load("routeros_access_repair"),
        )
    )


def patch_agent(source):
    source = once(source, '"version":"2.35"', '"version":"2.36"')
    marker = "class Handler("
    if source.count(marker) != 1:
        raise ValueError("Missing Handler class")
    blocks = [_write_path_modules()]
    if "def evaluate_once(" not in source:
        blocks.append(_load("ubuntu_self_heal_worker"))
    source = once(source, marker, "\n".join(blocks) + "\n" + marker)
    compile(source, "app.py", "exec")
    return source


def patch_executor(source):
    anchor = "def decide(ident,action,source='manual'):"
    if source.count(anchor) != 1:
        alt = "def decide(ident, action, source='manual'):"
        if source.count(alt) == 1:
            anchor = alt
        else:
            raise ValueError("Missing decide() anchor")
    source = once(source, anchor, _write_path_modules() + "\n" + anchor)
    compile(source, "executor.py", "exec")
    return source


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=Path)
    parser.add_argument("executor", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    outputs = {
        "app.py": patch_agent(args.agent.read_text(encoding="utf-8")),
        "executor.py": patch_executor(args.executor.read_text(encoding="utf-8")),
    }
    args.output.mkdir(mode=0o700)
    for name, content in outputs.items():
        path = args.output / name
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    main()
