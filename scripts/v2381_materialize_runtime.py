#!/usr/bin/env python3
"""Materialize full V2.38.1 agent/executor runtime artifacts for package-native remount.

Produces the complete upgrade-chain ``app.py`` / ``executor.py`` (not placeholders) into
``--out``. Exact ``f98a2ed9`` is never overwritten. Used by remount image builds and
parity/E2E tests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def materialize(out: Path) -> dict:
    sys.path.insert(0, str(ROOT / "tests"))
    sys.path.insert(0, str(ROOT))
    from scripts.release_agent_artifact import generate_release_agent_v238
    import importlib.util

    art = generate_release_agent_v238()
    agent = art["agent"].decode("utf-8")
    executor = art["executor"].decode("utf-8")
    path = ROOT / "upgrades" / "upgrade-infraops-v2381.py"
    spec = importlib.util.spec_from_file_location("upgrade_v2381_materialize", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    agent = mod.patch_agent(agent)
    executor = mod.patch_executor(executor)
    if "def infraops_main_startup(" not in agent:
        raise RuntimeError("infraops_main_startup_missing_after_patch")
    if "def dispatch(" not in executor:
        raise RuntimeError("executor_dispatch_missing_after_patch")
    out.mkdir(parents=True, exist_ok=True)
    (out / "app.py").write_text(agent, encoding="utf-8")
    (out / "executor.py").write_text(executor, encoding="utf-8")
    (out / "app.py").chmod(0o600)
    (out / "executor.py").chmod(0o600)
    meta = {
        "kind": "v2381_full_runtime_bundle",
        "version": "2.38.1",
        "exact_image_frozen": "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
        "overwrites_f98a2ed9": False,
        "placeholder": False,
        "agent_sha256": hashlib.sha256(agent.encode()).hexdigest(),
        "executor_sha256": hashlib.sha256(executor.encode()).hexdigest(),
        "release_content_sha256_v238": art.get("release_content_sha256"),
        "has_infraops_main_startup": True,
        "has_handler": "class Handler(" in agent,
        "has_dispatch": "def dispatch(" in executor,
    }
    (out / "runtime-manifest.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    meta = materialize(Path(args.out))
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
