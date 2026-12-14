#!/usr/bin/env python3
"""Build a V2.38.1 package-remount image context (no Exact f98a2ed9 rebuild).

Copies ``resolver/`` packages + full materialized runtime bundle (complete
JARVIS app.py/executor.py) into a Docker build context. Exact f98a2ed9 is never
overwritten. Never clears E-Stop, never enables physical writes, never auto-deploys.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHAINGUARD_PYTHON_DIGEST = (
    "sha256:d6c32247381f39d69ee601d04edf8691c6cf53263623885eeb536311b8c92c2d"
)
CHAINGUARD_PYTHON_DEV_DIGEST = (
    "sha256:30371a2658888f072852e17b80b1f4d7e18d70672564643004d8e61027a4f547"
)
AGENT_UID = 10001
AGENT_GID = 10001

REMOUNT_DOCKERFILE = f"""\
FROM cgr.dev/chainguard/python@{CHAINGUARD_PYTHON_DEV_DIGEST} AS builder
WORKDIR /build
USER root
COPY requirements.txt /build/requirements.txt
RUN set -euo pipefail \\
 && python -m pip install --no-cache-dir --upgrade 'pip==26.2.0' 'setuptools==84.1.0' 'wheel==0.48.0' \\
 && python -m pip install --no-cache-dir --target /packages -r /build/requirements.txt \\
 && PYTHONPATH=/packages python -c "import paramiko; assert paramiko.__version__=='5.1.0'" \\
 && python -c "import pathlib,shutil;[shutil.rmtree(p) for p in pathlib.Path('/packages').rglob('__pycache__') if p.is_dir()]"
COPY resolver /build/resolver
COPY scripts /build/scripts
COPY runtime /build/runtime
# FIX-113: runtime_loader assert_runtime_namespace_safety reads
# /app/docs/v2381/namespace-collision-classifications.json (repo-relative).
COPY docs/v2381/namespace-collision-classifications.json \\
     /build/docs/v2381/namespace-collision-classifications.json
# Host materialize keeps app.py/executor.py at 0600. Chainguard *runtime* has no
# chmod binary — fix modes in the DEV builder so COPY --from preserves a+rX for
# non-root agent UID 10001.
RUN chmod -R a+rX /packages /build/resolver /build/scripts /build/runtime /build/docs \\
 && python -c "import os; assert os.access('/build/runtime/app.py', os.R_OK); assert os.access('/build/runtime/executor.py', os.R_OK); assert os.access('/build/docs/v2381/namespace-collision-classifications.json', os.R_OK)"

FROM cgr.dev/chainguard/python@{CHAINGUARD_PYTHON_DIGEST}
USER root
COPY --from=builder /packages /app/packages
COPY --from=builder /build/resolver /app/resolver
COPY --from=builder /build/scripts /app/scripts
COPY --from=builder /build/runtime /app/runtime
COPY --from=builder /build/docs /app/docs
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONPATH=/app:/app/packages
ENV INFRAOPS_ALLOW_PHYSICAL_WRITES=0
ENV INFRAOPS_OPERATING_MODE=shadow
ENV JARVIS_HTTP_BIND=127.0.0.1
ENV INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}
ENV INFRAOPS_AGENT_HTTP_PORT=8090
ENV INFRAOPS_V2381_RUNTIME_DIR=/app/runtime
WORKDIR /app
USER {AGENT_UID}:{AGENT_GID}
CMD ["-m", "resolver.bootstrap.agent_main"]
"""


def materialize(context: Path, *, lock: Path) -> dict:
    context.mkdir(parents=True, exist_ok=True)
    if context.resolve() == ROOT.resolve():
        raise SystemExit("refuse_to_write_remount_into_repo_root")
    (context / "Dockerfile").write_text(REMOUNT_DOCKERFILE, encoding="utf-8")
    shutil.copy2(lock, context / "requirements.txt")
    for name in ("resolver", "scripts"):
        dest = context / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(
            ROOT / name,
            dest,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
    # FIX-113 collision registry — required inside the image at /app/docs/v2381/.
    classifications = (
        ROOT / "docs" / "v2381" / "namespace-collision-classifications.json"
    )
    if not classifications.is_file():
        raise SystemExit("namespace_collision_classifications_missing")
    docs_dest = context / "docs" / "v2381"
    docs_dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(classifications, docs_dest / classifications.name)

    # Full runtime bundle (not placeholders).
    sys.path.insert(0, str(ROOT))
    from scripts.v2381_materialize_runtime import materialize as materialize_runtime

    runtime_meta = materialize_runtime(context / "runtime")
    files = sorted(p.relative_to(context).as_posix() for p in context.rglob("*") if p.is_file())
    digest = hashlib.sha256()
    for rel in files:
        digest.update(rel.encode())
        digest.update(b"\0")
        digest.update((context / rel).read_bytes())
    meta = {
        "kind": "v2381_package_remount",
        "version": "2.38.1",
        "exact_rebuild": False,
        "exact_image_frozen": "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
        "new_image_tag": "infraops-ai:2.38.1-remount",
        "overwrites_f98a2ed9": False,
        "agent_uid": AGENT_UID,
        "physical_writes": False,
        "operating_mode": "shadow",
        "default_cmd": ["-m", "resolver.bootstrap.agent_main"],
        "handler_module": "resolver.bootstrap.agent_handler",
        "dispatch_module": "resolver.bootstrap.executor_dispatch",
        "runtime_bundle": runtime_meta,
        "placeholder_ui": False,
        "context_sha256": digest.hexdigest(),
        "file_count": len(files),
        "operator_signoff_required": True,
        "auto_deploy": False,
        "pip_fail_hard": True,
        "no_or_true_on_deps": True,
    }
    (context / "remount-manifest.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--lock",
        default=str(ROOT / "requirements-integrations.lock.txt"),
    )
    args = parser.parse_args(argv)
    meta = materialize(Path(args.out), lock=Path(args.lock))
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
