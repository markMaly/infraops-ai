#!/usr/bin/env python3
"""Build a V2.38.1 package-remount image context (no Exact f98a2ed9 overwrite).

Copies ``resolver/`` packages + thin entrypoints into a Docker build context that
uses PYTHONPATH package imports instead of unsafe source flattening.

Operator sign-off is required before promoting the resulting image. This script
never clears Emergency Stop, never enables physical writes, and never auto-deploys.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Chainguard pins mirrored from runtime_dependencies (SEC-15).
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
 && python - <<'PY' \\
from pathlib import Path
for p in Path('/packages').rglob('__pycache__'):
    if p.is_dir():
        import shutil
        shutil.rmtree(p, ignore_errors=False)
PY
COPY resolver /build/resolver
COPY scripts /build/scripts

FROM cgr.dev/chainguard/python@{CHAINGUARD_PYTHON_DIGEST}
USER root
COPY --from=builder /packages /app/packages
COPY --from=builder /build/resolver /app/resolver
COPY --from=builder /build/scripts /app/scripts
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONPATH=/app:/app/packages
ENV INFRAOPS_ALLOW_PHYSICAL_WRITES=0
ENV INFRAOPS_OPERATING_MODE=shadow
ENV JARVIS_HTTP_BIND=127.0.0.1
ENV INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}
ENV INFRAOPS_AGENT_HTTP_PORT=8090
WORKDIR /app
USER {AGENT_UID}:{AGENT_GID}
# Functional production default: package-native agent listen path.
# Operators may still pass --check-import-safe for preflight.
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
    parser.add_argument("--out", required=True, help="Build context directory (outside repo root OK)")
    parser.add_argument(
        "--lock",
        default=str(ROOT / "requirements-integrations.lock.txt"),
        help="Pinned requirements lock",
    )
    args = parser.parse_args(argv)
    meta = materialize(Path(args.out), lock=Path(args.lock))
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
