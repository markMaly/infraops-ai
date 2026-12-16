"""Prepare pinned runtime dependencies without stopping production services.

The NUC uses distro Python for the sandbox/executor and a separate Docker
Python for the agent. Never execute the candidate app against production data
during dependency preparation. Build an isolated, credential-free context.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import stat
import sys
from dataclasses import dataclass

HOST_PACKAGES = {
    "cryptography": "python3-cryptography",
    "paramiko": "python3-paramiko",
    "dns": "python3-dnspython",
    "bubblewrap": "bubblewrap",
}
IMPORTS = "from cryptography.fernet import Fernet; import paramiko; import dns.resolver"
DOCKER = "/usr/bin/docker"
# AUD-R3-06 / SEC-15: production base pinned by digest (see deploy/security-scanner-pins.json).
# Historical Debian slim pin retained for enrolled-host Dockerfile allowlist only.
PYTHON_SLIM_DIGEST = "sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
PYTHON_SLIM_IMAGE = "python:3.12-slim@" + PYTHON_SLIM_DIGEST
# SEC-15 High=0 winner: Chainguard/Wolfi multi-stage (Paramiko B+C; no OpenSSH; no sid mix).
CHAINGUARD_PYTHON_DIGEST = (
    "sha256:d6c32247381f39d69ee601d04edf8691c6cf53263623885eeb536311b8c92c2d"
)
CHAINGUARD_PYTHON_DEV_DIGEST = (
    "sha256:30371a2658888f072852e17b80b1f4d7e18d70672564643004d8e61027a4f547"
)
CHAINGUARD_PYTHON_IMAGE = "cgr.dev/chainguard/python@" + CHAINGUARD_PYTHON_DIGEST
CHAINGUARD_PYTHON_DEV_IMAGE = (
    "cgr.dev/chainguard/python@" + CHAINGUARD_PYTHON_DEV_DIGEST
)
# Exact build tooling (no floating >=). Hashes in requirements-build-tools.lock.txt.
# wheel>=0.47.0 clears CVE-2026-24049 HIGH (0.45.1 affected). Align with R3-04 clean 0.48.0.
PIP_BUILD_TOOLS = "'pip==26.2.0' 'setuptools==84.1.0' 'wheel==0.48.0'"
# AUD-R3-02: public web/API identity (matches staging F-03). Privileged recovery
# stays on the host systemd executor, not in this container.
AGENT_RUNTIME_UID = 10001
AGENT_RUNTIME_GID = 10001
AGENT_RUNTIME_USER = "%s:%s" % (AGENT_RUNTIME_UID, AGENT_RUNTIME_GID)
# Historical enrolled hosts may still carry a floating-tag / root LEGACY Dockerfile until
# the next authorized prepare_agent rewrite; keep accepting those exact texts.
LEGACY_DOCKERFILE_FLOATING = """FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py /app/app.py
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "app.py"]
"""
# Pre-AUD-R3-01 non-root recipe (no apt security upgrade) — allowlist only.
_LEGACY_DOCKERFILE_NONROOT_PRE_R301 = """FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client \\
 && groupadd --gid 10001 infraops \\
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin infraops \\
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py /app/app.py
RUN chown -R 10001:10001 /app
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["python", "app.py"]
"""
# Pre-AUD-R3-01-B+C: openssh-client still installed (allowlist until prepare_agent rewrite).
_LEGACY_DOCKERFILE_NONROOT_WITH_OPENSSH = """FROM python:3.12-slim
RUN apt-get update \\
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-client \\
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \\
 && groupadd --gid 10001 infraops \\
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin infraops \\
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py /app/app.py
RUN chown -R 10001:10001 /app
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["python", "app.py"]
"""
# AUD-R3-01 B+C: OpenSSH client removed — Paramiko transport in agent/executor.
# Still apply FixedVersion apt upgrades for the pinned base (no sid mix).
# AUD-R3-02: non-root public agent USER 10001 preserved.
_LEGACY_DOCKERFILE_NONROOT = """FROM python:3.12-slim
RUN apt-get update \\
 && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \\
 && groupadd --gid 10001 infraops \\
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin infraops \\
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py /app/app.py
RUN chown -R 10001:10001 /app
ENV PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
CMD ["python", "app.py"]
"""
_LEGACY_DOCKERFILE_NONROOT_WITH_OPENSSH_PINNED = _LEGACY_DOCKERFILE_NONROOT_WITH_OPENSSH.replace(
    "FROM python:3.12-slim",
    "FROM " + PYTHON_SLIM_IMAGE,
)
LEGACY_DOCKERFILE = _LEGACY_DOCKERFILE_NONROOT.replace(
    "FROM python:3.12-slim",
    "FROM " + PYTHON_SLIM_IMAGE,
)
_LEGACY_DOCKERFILE_NONROOT_PRE_R301_PINNED = _LEGACY_DOCKERFILE_NONROOT_PRE_R301.replace(
    "FROM python:3.12-slim",
    "FROM " + PYTHON_SLIM_IMAGE,
)
# Pre-AUD-R3-02 digest-pinned root recipe (allowlist until prepare_agent rewrite).
_LEGACY_DOCKERFILE_PRE_R302 = LEGACY_DOCKERFILE_FLOATING.replace(
    "FROM python:3.12-slim",
    "FROM " + PYTHON_SLIM_IMAGE,
)
# Pre-SEC-15 managed recipe (Debian trixie slim + apt upgrade, no openssh) — allowlist.
_MANAGED_DOCKERFILE_PRE_SEC15 = LEGACY_DOCKERFILE.replace(
    "COPY app.py /app/app.py",
    "COPY requirements.txt /app/requirements.txt\n"
    "RUN python -m pip install --no-cache-dir --upgrade "
    + PIP_BUILD_TOOLS + " \\\n"
    " && python -m pip install --no-cache-dir -r /app/requirements.txt \\\n"
    " && python -m pip check \\\n"
    " && rm -f /usr/local/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json \\\n"
    " && sed -i '/^setuptools==/d' "
    "/usr/local/lib/python3.12/site-packages/pip/_vendor/vendor.txt\n"
    "COPY app.py /app/app.py",
)
# SEC-15: Chainguard/Wolfi clears OS High=47 on trixie. Multi-stage keeps Paramiko
# 5.1.0 from the lockfile, never installs OpenSSH, never mixes Debian sid.
MANAGED_DOCKERFILE = (
    "FROM " + CHAINGUARD_PYTHON_DEV_IMAGE + " AS builder\n"
    "WORKDIR /build\n"
    "USER root\n"
    "COPY requirements.txt /build/requirements.txt\n"
    "RUN python -m pip install --no-cache-dir --upgrade "
    + PIP_BUILD_TOOLS + " \\\n"
    " && python -m pip install --no-cache-dir --target /packages "
    "-r /build/requirements.txt \\\n"
    " && PYTHONPATH=/packages python -c "
    "\"import paramiko; assert paramiko.__version__=='5.1.0'\" \\\n"
    " && python -c \"import pathlib,shutil;[shutil.rmtree(p) for p in "
    "pathlib.Path('/packages').rglob('__pycache__') if p.is_dir()]\"\n"
    "COPY app.py /build/app.py\n"
    "\n"
    "FROM " + CHAINGUARD_PYTHON_IMAGE + "\n"
    "USER root\n"
    "COPY --from=builder /packages /app/packages\n"
    "COPY --from=builder /build/app.py /app/app.py\n"
    "ENV PYTHONDONTWRITEBYTECODE=1\n"
    "ENV PYTHONPATH=/app/packages\n"
    "WORKDIR /app\n"
    "USER " + AGENT_RUNTIME_USER + "\n"
    # Base image ENTRYPOINT is already python — CMD must be the script only.
    'CMD ["app.py"]\n'
)
# Pre-AUD-R3-01 managed: non-root + digest pin + current PIP pins, no apt upgrade.
_MANAGED_DOCKERFILE_NONROOT_PRE_R301 = _LEGACY_DOCKERFILE_NONROOT_PRE_R301_PINNED.replace(
    "COPY app.py /app/app.py",
    "COPY requirements.txt /app/requirements.txt\n"
    "RUN python -m pip install --no-cache-dir --upgrade "
    + PIP_BUILD_TOOLS + " \\\n"
    " && python -m pip install --no-cache-dir -r /app/requirements.txt \\\n"
    " && python -m pip check \\\n"
    " && rm -f /usr/local/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json \\\n"
    " && sed -i '/^setuptools==/d' "
    "/usr/local/lib/python3.12/site-packages/pip/_vendor/vendor.txt\n"
    "COPY app.py /app/app.py",
)
# Pre-AUD-R3-02 managed recipe with R3-06 pins but root USER — allowlist only.
_MANAGED_DOCKERFILE_PRE_R302 = _LEGACY_DOCKERFILE_PRE_R302.replace(
    "COPY app.py /app/app.py",
    "COPY requirements.txt /app/requirements.txt\n"
    "RUN python -m pip install --no-cache-dir --upgrade "
    + PIP_BUILD_TOOLS + " \\\n"
    " && python -m pip install --no-cache-dir -r /app/requirements.txt \\\n"
    " && python -m pip check \\\n"
    " && rm -f /usr/local/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json \\\n"
    " && sed -i '/^setuptools==/d' "
    "/usr/local/lib/python3.12/site-packages/pip/_vendor/vendor.txt\n"
    "COPY app.py /app/app.py",
)
# Pre-AUD-R3-06 managed recipe (floating base + range pins) — allowlist only.
_MANAGED_DOCKERFILE_PRE_R306 = LEGACY_DOCKERFILE_FLOATING.replace(
    "COPY app.py /app/app.py",
    "COPY requirements.txt /app/requirements.txt\n"
    "RUN python -m pip install --no-cache-dir --upgrade "
    "'pip>=26.2.0' 'setuptools>=84.1.0' 'wheel' \\\n"
    " && python -m pip install --no-cache-dir -r /app/requirements.txt \\\n"
    " && python -m pip check \\\n"
    " && rm -f /usr/local/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json \\\n"
    " && sed -i '/^setuptools==/d' "
    "/usr/local/lib/python3.12/site-packages/pip/_vendor/vendor.txt\n"
    "COPY app.py /app/app.py",
)
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
LOCK_LINE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*==[0-9][A-Za-z0-9.+!-]*")


class RuntimeDependencyError(RuntimeError):
    """Fixed, credential-free reason suitable for operator logs."""
    def __init__(self, stage):
        self.stage = stage
        super().__init__("runtime_dependency_failed:" + stage)


def _run(run, argv, stage, **kwargs):
    try:
        return run(argv, **kwargs)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeDependencyError(stage) from None


def missing_host_packages(*, run):
    missing = []
    for module, package in HOST_PACKAGES.items():
        if module == "bubblewrap":
            if not Path("/usr/bin/bwrap").is_file() or not os.access("/usr/bin/bwrap", os.X_OK):
                missing.append(package)
            continue
        statement = "import dns.resolver" if module == "dns" else "import " + module
        try:
            run([sys.executable, "-B", "-c", statement], timeout=15)
        except subprocess.CalledProcessError:
            missing.append(package)
    return missing


def ensure_host_dependencies(*, run):
    """Install only missing Ubuntu/Debian distro packages after authorization."""
    missing = missing_host_packages(run=run)
    if not missing:
        return []
    if os.geteuid() != 0 or Path(sys.executable).resolve().parent != Path("/usr/bin"):
        raise RuntimeDependencyError("host_requires_root_distro_python")
    release = Path("/etc/os-release").read_text(encoding="utf-8")
    if not re.search(r'^ID=(?:"(?:ubuntu|debian)"|ubuntu|debian)$', release, re.M):
        raise RuntimeDependencyError("host_distribution_unsupported")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
           "LANG": "C.UTF-8", "DEBIAN_FRONTEND": "noninteractive"}
    _run(run, ["/usr/bin/apt-get", "update"], "host_apt_update", env=env, timeout=600)
    _run(run, ["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", *missing],
         "host_apt_install", env=env, timeout=900)
    if missing_host_packages(run=run):
        raise RuntimeDependencyError("host_import_check")
    return missing


def validate_lock(lock):
    """Only exact PyPI package pins; no URLs, includes, pip flags or index overrides."""
    names = set()
    for raw in lock.decode("utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not LOCK_LINE.fullmatch(line):
            raise RuntimeDependencyError("invalid_requirements_lock")
        name = line.split("==", 1)[0].lower()
        if name in names:
            raise RuntimeDependencyError("duplicate_requirements_pin")
        names.add(name)
    if not {"cryptography", "paramiko", "dnspython"} <= names:
        raise RuntimeDependencyError("missing_required_pins")


@dataclass(frozen=True)
class PreparedAgent:
    image_id: str
    image_name: str
    compose_up: tuple[str, ...]
    agent_sha256: str
    compose_prefix: tuple[str, ...] = ()
    pids_limit: int = 512
    memory_limit: int = 2147483648
    runtime_kind: str = "legacy_flattened"


def prepared_runtime_command(prepared: PreparedAgent) -> dict:
    """Explicit startup contract; reject unknown runtime kinds."""
    if prepared.runtime_kind == "legacy_flattened":
        return {"command": ["python", "app.py"]}
    if prepared.runtime_kind == "package_native":
        return {"entrypoint": ["python"],
                "command": ["-m", "resolver.bootstrap.agent_main"]}
    raise RuntimeDependencyError("unsupported_prepared_runtime_kind")


def _compose_recipe(config, *, run):
    """Support the enrolled NUC single-context Compose agent, fail on custom builds."""
    row = config["process_identity"]["agent"]
    service = row["compose_service"]
    project = row["compose_project"]
    matches = []
    for argv in config["start_commands"]:
        if len(argv) > 3 and argv[0] in ("docker", DOCKER) and argv[1] == "compose" and "up" in argv:
            index = argv.index("up")
            if argv[-1] != service or set(argv[index + 1:-1]) - {
                "-d", "--detach", "--force-recreate", "--no-deps", "--build", "--no-build",
            }:
                raise RuntimeDependencyError("unsupported_compose_start_command")
            matches.append([DOCKER, *argv[1:index]])
    if len(matches) != 1:
        raise RuntimeDependencyError("compose_start_command_ambiguous")
    prefix = matches[0]
    cwd = config["command_cwd"]
    data = json.loads(_run(run, [*prefix, "config", "--format", "json"],
                           "compose_config", cwd=cwd, timeout=30))
    if data.get("name") != project:
        raise RuntimeDependencyError("compose_project_mismatch")
    spec = data.get("services", {}).get(service, {})
    build = spec.get("build")
    if not isinstance(build, dict):
        raise RuntimeDependencyError("compose_build_missing")
    context = Path(build.get("context", "")).resolve()
    if context != Path(config["agent_path"]).parent.resolve():
        raise RuntimeDependencyError("compose_build_context_mismatch")
    if build.get("dockerfile", "Dockerfile") != "Dockerfile":
        raise RuntimeDependencyError("compose_custom_dockerfile")
    if any(v for k, v in build.items() if k not in ("context", "dockerfile")):
        raise RuntimeDependencyError("compose_custom_build_options")
    dockerfile = context / "Dockerfile"
    if dockerfile.is_symlink() or not dockerfile.is_file():
        raise RuntimeDependencyError("compose_dockerfile_missing")
    _managed_openssh = _LEGACY_DOCKERFILE_NONROOT_WITH_OPENSSH_PINNED.replace(
        "COPY app.py /app/app.py",
        "COPY requirements.txt /app/requirements.txt\n"
        "RUN python -m pip install --no-cache-dir --upgrade "
        + PIP_BUILD_TOOLS + " \\\n"
        " && python -m pip install --no-cache-dir -r /app/requirements.txt \\\n"
        " && python -m pip check \\\n"
        " && rm -f /usr/local/lib/python3.12/site-packages/pip/_vendor/bom.cdx.json \\\n"
        " && sed -i '/^setuptools==/d' "
        "/usr/local/lib/python3.12/site-packages/pip/_vendor/vendor.txt\n"
        "COPY app.py /app/app.py",
    )
    accepted = {
        LEGACY_DOCKERFILE.strip(),
        LEGACY_DOCKERFILE_FLOATING.strip(),
        _LEGACY_DOCKERFILE_PRE_R302.strip(),
        _LEGACY_DOCKERFILE_NONROOT_PRE_R301_PINNED.strip(),
        _LEGACY_DOCKERFILE_NONROOT_WITH_OPENSSH_PINNED.strip(),
        MANAGED_DOCKERFILE.strip(),
        MANAGED_DOCKERFILE.replace("python -m pip install", "pip install").strip(),
        _MANAGED_DOCKERFILE_PRE_SEC15.strip(),
        _MANAGED_DOCKERFILE_PRE_SEC15.replace("python -m pip install", "pip install")
        .replace(" && python -m pip check", "").strip(),
        _managed_openssh.strip(),
        _managed_openssh.replace("python -m pip install", "pip install")
        .replace(" && python -m pip check", "").strip(),
        _MANAGED_DOCKERFILE_NONROOT_PRE_R301.strip(),
        _MANAGED_DOCKERFILE_NONROOT_PRE_R301.replace("python -m pip install", "pip install")
        .replace(" && python -m pip check", "").strip(),
        _MANAGED_DOCKERFILE_PRE_R302.strip(),
        _MANAGED_DOCKERFILE_PRE_R302.replace("python -m pip install", "pip install")
        .replace(" && python -m pip check", "").strip(),
        _MANAGED_DOCKERFILE_PRE_R306.strip(),
        _MANAGED_DOCKERFILE_PRE_R306.replace("python -m pip install", "pip install")
        .replace(" && python -m pip check", "").strip(),
    }
    if dockerfile.read_text(encoding="utf-8").strip() not in accepted:
        raise RuntimeDependencyError("compose_dockerfile_unmanaged")
    name = spec.get("image") or f"{project}-{service}"
    # Local Compose image only. No registry pushes, digest references or arbitrary tags.
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*(?::[A-Za-z0-9_.-]+)?", name):
        raise RuntimeDependencyError("compose_image_name_unsupported")
    actual = _run(run, [DOCKER, "inspect", "--type", "container", "--format",
                       "{{.Config.Image}}", "--", row["container_id"]],
                  "compose_enrolled_image", timeout=15).decode().strip()
    if actual != name:
        raise RuntimeDependencyError("compose_enrolled_image_mismatch")
    return name, tuple([*prefix, "up", "-d", "--force-recreate", "--no-deps",
                        "--no-build", "--pull", "never", service]), tuple(prefix)


def prepare_agent(config, plan, sources, work, lock, *, run):
    """Build and smoke-test exact candidate image before production is quiesced."""
    if config["process_identity"]["agent"]["kind"] != "docker":
        return None
    validate_lock(lock)
    name, compose_up, prefix = _compose_recipe(config, run=run)
    context = Path(work) / "runtime-image"
    context.mkdir(mode=0o700)
    agent = sources["agent_path"]
    expected = hashlib.sha256(agent).hexdigest()
    (context / "Dockerfile").write_text(MANAGED_DOCKERFILE, encoding="utf-8")
    (context / "requirements.txt").write_bytes(lock)
    (context / "app.py").write_bytes(agent)
    # Service umask 0077 would otherwise leave COPY sources mode 0600 and fail the
    # nobody (65534) smoke-test read. Make build context world-readable explicitly.
    for filename in ("Dockerfile", "requirements.txt", "app.py"):
        path = context / filename
        info = path.lstat()
        if path.is_symlink() or not stat.S_ISREG(info.st_mode):
            raise RuntimeDependencyError("docker_build_context_untrusted")
        path.chmod(0o644)
    iid = Path(work) / "runtime-image.id"
    _run(run, [DOCKER, "build", "--iidfile", str(iid), str(context)],
         "docker_build", timeout=1200)
    image = iid.read_text(encoding="utf-8").strip()
    if not IMAGE_ID.fullmatch(image):
        raise RuntimeDependencyError("docker_image_id_invalid")
    # No production mounts, env, secrets, sockets or network; never run app.py.
    # Isolated temp SQLite proves the image can open a private DB without host binds.
    check = (IMPORTS + "; import hashlib, pathlib, sqlite3, tempfile; p=pathlib.Path('/app/app.py'); "
             "data=p.read_bytes(); assert hashlib.sha256(data).hexdigest()==" + repr(expected)
             + "; compile(data, str(p), 'exec'); "
             "db=tempfile.NamedTemporaryFile(suffix='.db'); "
             "conn=sqlite3.connect(db.name); conn.execute('create table infraops_smoke(x)'); "
             "conn.commit(); conn.close(); print('RUNTIME DEPENDENCIES OK')")
    isolated = [DOCKER, "run", "--rm", "--network", "none", "--read-only",
                "--tmpfs", "/tmp:rw,mode=1777,size=16m",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", "65534:65534", "--entrypoint", "python", image]
    _run(run, [*isolated, "-B", "-c", check], "docker_import_smoke_test", timeout=90)
    # Chainguard/distroless runtimes may omit pip; prefer pip check when present,
    # otherwise verify locked runtime packages via importlib.metadata (fail-closed).
    pip_or_metadata = (
        "import importlib.util, sys\n"
        "if importlib.util.find_spec('pip') is not None:\n"
        "    import subprocess\n"
        "    subprocess.check_call([sys.executable, '-m', 'pip', 'check'])\n"
        "else:\n"
        "    import importlib.metadata as md\n"
        "    for req in ('cryptography', 'paramiko', 'dnspython', 'pysnmp'):\n"
        "        md.version(req)\n"
        "    assert md.version('paramiko') == '5.1.0'\n"
        "    print('RUNTIME METADATA CHECK OK')\n"
    )
    _run(run, [*isolated, "-B", "-c", pip_or_metadata], "docker_pip_check", timeout=90)
    workers = sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                  and n.func.id in ("start_observed_worker", "Thread")
                  for n in ast.walk(ast.parse(agent)))
    pids = max(512, 4 * (workers + 16))
    if pids > 4096:
        raise RuntimeDependencyError("worker_budget_excessive")
    thread_probe = ("import threading; e=threading.Event(); "
                    "ts=[threading.Thread(target=e.wait,daemon=True) for _ in range("
                    + str(workers + 32) + ")]; "
                    "[t.start() for t in ts]; e.set(); [t.join() for t in ts]")
    # Exercise bounded thread creation with the same resource budget as deployment.
    _run(run, [*isolated[:2], "--pids-limit", str(pids), "--memory", "2g",
               *isolated[2:], "-B", "-c", thread_probe], "docker_thread_budget", timeout=90)
    return PreparedAgent(image, name, compose_up, expected, prefix, pids)


def prepare_imported_package_agent(config, sources, *, image_id, run):
    """Check an already imported immutable image without rebuilding or promoting it.

    Only the trusted installer may import an archive after consuming approval.
    This preparation helper does not authorize or perform that import.
    """
    if not isinstance(image_id, str) or not IMAGE_ID.fullmatch(image_id):
        raise RuntimeDependencyError("docker_image_id_invalid")
    if image_id == "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca":
        raise RuntimeDependencyError("exact_image_forbidden")
    name, compose_up, prefix = _compose_recipe(config, run=run)
    actual = _run(run, [DOCKER, "image", "inspect", "--format", "{{.Id}}", image_id],
                  "package_image_inspect", timeout=15).decode().strip()
    if actual != image_id:
        raise RuntimeDependencyError("package_image_identity_mismatch")
    agent = sources["agent_path"]
    expected = hashlib.sha256(agent).hexdigest()
    executor = hashlib.sha256(sources["executor_path"]).hexdigest()
    check = (
        "import hashlib, pathlib, os; "
        "assert os.geteuid() == 10001 and os.getegid() == 10001; "
        "assert hashlib.sha256(pathlib.Path('/app/runtime/app.py').read_bytes()).hexdigest() == "
        + repr(expected)
        + "; assert hashlib.sha256(pathlib.Path('/app/runtime/executor.py').read_bytes()).hexdigest() == "
        + repr(executor)
    )
    isolated = [DOCKER, "run", "--rm", "--pull", "never", "--network", "none",
                "--read-only", "--cap-drop", "ALL", "--security-opt",
                "no-new-privileges", "--user", "10001:10001",
                "--pids-limit", "512", "--memory", "2g",
                "--entrypoint", "python", image_id]
    _run(run, [*isolated, "-B", "-c", check],
         "package_runtime_hash_verification", timeout=90)
    workers = sum(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                  and n.func.id in ("start_observed_worker", "Thread")
                  for n in ast.walk(ast.parse(agent)))
    pids = max(512, 4 * (workers + 16))
    if pids > 4096:
        raise RuntimeDependencyError("worker_budget_excessive")
    return PreparedAgent(image_id, name, compose_up, expected, prefix, pids,
                         runtime_kind="package_native")


def start_prepared_agent(config, prepared, *, run):
    """After the durable candidate-start boundary, use tested image, never rebuild."""
    _run(run, [DOCKER, "image", "tag", prepared.image_id, prepared.image_name],
         "docker_promote_verified_image", timeout=30)
    for argv in config["start_commands"]:
        if len(argv) > 3 and argv[0] in ("docker", DOCKER) and argv[1] == "compose" and "up" in argv:
            command = tuple(arg for arg in argv if arg != "--build")
            if "--no-build" not in command:
                command = (*command[:-1], "--no-build", command[-1])
            if "--pull" not in command:
                command = (*command[:-1], "--pull", "never", command[-1])
        else:
            command = argv
        _run(run, list(command), "candidate_service_start",
             cwd=config["command_cwd"], timeout=120)


def verify_started_image(container_id, prepared, *, run):
    actual = _run(run, [DOCKER, "inspect", "--type", "container", "--format",
                       "{{.Image}}", "--", container_id],
                  "docker_started_image_inspect", timeout=15).decode().strip()
    if actual != prepared.image_id:
        raise RuntimeDependencyError("docker_started_image_mismatch")
    # AUD-R3-02: runtime verification that the public agent is not root.
    euid = _run(
        run,
        [DOCKER, "exec", "--", container_id, "python", "-B", "-c",
         "import os; print(os.geteuid())"],
        "docker_started_euid_inspect",
        timeout=15,
    ).decode().strip()
    if euid != str(AGENT_RUNTIME_UID):
        raise RuntimeDependencyError("runtime_agent_euid_mismatch")


def _trusted_private_parent(path):
    if path.resolve() != path:
        raise RuntimeDependencyError("runtime_path_symlink")
    for parent in (path, *path.parents):
        if not parent.exists():
            continue
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeDependencyError("runtime_parent_untrusted")


def _forbid_docker_sock(spec):
    """Public agent/web must never receive an unrestricted Docker control socket."""
    for key in ("volumes", "mounts"):
        for entry in spec.get(key) or []:
            if isinstance(entry, str):
                blob = entry
            elif isinstance(entry, dict):
                blob = " ".join(
                    str(entry.get(field) or "")
                    for field in ("source", "Source", "target", "Target", "destination", "Destination")
                )
            else:
                continue
            if re.search(r"(?i)(/var)?/run/docker\.sock|docker\.sock", blob):
                raise RuntimeDependencyError("runtime_docker_sock_forbidden")


def _secure_database(path, uid=AGENT_RUNTIME_UID, gid=AGENT_RUNTIME_GID):
    """Align SQLite ownership with the non-root public agent UID (AUD-R3-02)."""
    _trusted_private_parent(path.parent)
    for suffix in ("", "-wal", "-shm", "-journal"):
        item = Path(str(path) + suffix)
        try:
            fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if suffix:
                continue
            raise
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise RuntimeDependencyError("database_file_untrusted")
            if info.st_uid not in (0, uid):
                raise RuntimeDependencyError("database_file_untrusted")
            # Quiescent deploy migrates legacy root-owned DB files to the agent UID.
            if info.st_uid != uid or info.st_gid != gid:
                os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), 0o600)
    os.chmod(path.parent, 0o700)


def _merge_env(path, assignments, atomic_write):
    lines = []
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise RuntimeDependencyError("runtime_env_untrusted")
        lines = [line for line in path.read_text().splitlines()
                 if line.strip().partition("=")[0].strip() not in assignments]
    lines.extend(key + "=" + value for key, value in sorted(assignments.items()))
    atomic_write(path, ("\n".join(lines) + "\n").encode())


def configure_runtime(config, prepared, commit, prod_config, agent_env, backup, *, run, atomic_write):
    """Apply managed NUC settings only while services are quiescent.

    Keep existing Compose volumes and env files. Add a dedicated override rather
    than rewriting the user's Compose YAML. The override is also used on future
    deployments; it contains no secret material.
    """
    startup = prepared_runtime_command(prepared)
    if not re.fullmatch(r"[a-f0-9]{40}", commit or ""):
        raise RuntimeDependencyError("runtime_release_invalid")
    if os.geteuid() != 0:
        raise RuntimeDependencyError("runtime_root_required")
    root = Path(config["command_cwd"]).resolve()
    dbs = config.get("database_paths") or []
    if len(dbs) != 1 or Path(dbs[0]) != root / "data/history.db":
        raise RuntimeDependencyError("runtime_database_layout_unsupported")
    db = Path(dbs[0])
    row = config["process_identity"]["executor"]
    if row["kind"] != "systemd":
        raise RuntimeDependencyError("runtime_executor_layout_unsupported")
    unit = row["unit"]
    user = _run(run, ["/usr/bin/systemctl", "show", "-p", "User", "--value", unit],
                "executor_user", timeout=10).decode().strip()
    if user not in ("", "root"):
        raise RuntimeDependencyError("runtime_executor_uid_unsupported")
    agent = config["process_identity"]["agent"]
    service = agent["compose_service"]
    original = json.loads(_run(run, [*prepared.compose_prefix, "config", "--format", "json"],
                               "runtime_compose_config", cwd=str(root), timeout=30))
    spec = original["services"][service]
    # AUD-R3-02: allow legacy root/unset enrollments so the override can force
    # non-root; reject unknown custom UIDs that would fight the public-agent identity.
    allowed_users = {
        "0", "0:0", "root", "",
        str(AGENT_RUNTIME_UID), AGENT_RUNTIME_USER,
        "%s:%s" % (AGENT_RUNTIME_UID, AGENT_RUNTIME_GID),
    }
    if str(spec.get("user") or "0") not in allowed_users:
        raise RuntimeDependencyError("runtime_agent_uid_unsupported")
    _forbid_docker_sock(spec)
    if not any(v.get("type") == "bind" and v.get("source") == str(db.parent)
               and v.get("target") == "/data" and not v.get("read_only")
               for v in spec.get("volumes", []) if isinstance(v, dict)):
        raise RuntimeDependencyError("runtime_database_mount_missing")
    _trusted_private_parent(agent_env.parent)
    agent_env.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    executor_env = agent_env.with_name("executor.env")
    dropdir = Path("/etc/systemd/system") / (unit + ".d")
    _trusted_private_parent(dropdir)
    dropdir.mkdir(mode=0o755, exist_ok=True)
    dropin = dropdir / "zz-executor-runtime.conf"
    # Preserve the existing start/stop Compose configuration. The generated
    # file is appended to the actual commands used for every subsequent start.
    override = root / "compose.infraops-runtime.json"
    files = (agent_env, executor_env, dropin, override)
    for index, item in enumerate(files):
        if item.exists() or item.is_symlink():
            info = item.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022:
                raise RuntimeDependencyError("runtime_config_untrusted")
            atomic_write(Path(backup) / ("runtime-config-%s.bak" % index), item.read_bytes())
    # Only add a config mount when absent. Existing mounts are otherwise untouched.
    mounts = spec.get("volumes", [])
    if not any(v.get("source") == str(prod_config) and v.get("target") == str(prod_config)
               and v.get("read_only") for v in mounts if isinstance(v, dict)):
        raise RuntimeDependencyError("runtime_production_config_mount_missing")
    # Public web/API = non-root agent. Privileged recovery/fencing/emergency-stop
    # remains the host systemd executor (separate identity).
    base = {"INFRAOPS_OPERATING_MODE": "shadow", "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
            "INFRAOPS_PRODUCTION_CONFIG": str(prod_config), "INFRAOPS_AI_CLOUD_PROVIDER": "openai",
            "INFRAOPS_AI_LOCAL_PROVIDER": "null", "INFRAOPS_DEPLOYED_COMMIT": commit,
            "INFRAOPS_AGENT_DATABASE_UID": str(AGENT_RUNTIME_UID),
            "INFRAOPS_REQUIRE_NON_ROOT_AGENT": "1",
            "INFRAOPS_PRIVILEGED_RECOVERY_WORKER": "infraops-executor",
            # SEC-16 F-03: prefer loopback; tunnel to 127.0.0.1 (see CLOUDFLARE_ZERO_TRUST_MANUAL).
            "JARVIS_HTTP_BIND": "127.0.0.1"}
    _secure_database(db, uid=AGENT_RUNTIME_UID, gid=AGENT_RUNTIME_GID)
    _merge_env(agent_env, {**base, "INFRAOPS_AGENT_STOP_DATABASE": "/data/history.db"}, atomic_write)
    _merge_env(executor_env, {**base, "INFRAOPS_AGENT_STOP_DATABASE": str(db)}, atomic_write)
    atomic_write(dropin, ("[Service]\nEnvironmentFile=" + str(executor_env) +
                         "\nUMask=0077\n"
                         "# AUD-R3-02: privileged recovery worker (fencing, remediation, e-stop)\n"
                         ).encode())
    # Explicit non-secret environment wins over stale Compose env_file values.
    # Least privilege: non-root user, drop caps, no-new-privileges, read-only root,
    # tmpfs scratch, resource ceilings — no Docker socket.
    desired = {"services": {service: {
                "user": AGENT_RUNTIME_USER,
                "privileged": False,
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "tmpfs": ["/tmp:rw,mode=1777,size=64m"],
                "pids_limit": max(prepared.pids_limit, int(spec.get("pids_limit") or 0), 512),
                "mem_limit": max(prepared.memory_limit, int(spec.get("mem_limit") or 0), 2147483648),
                "environment": {**base, "INFRAOPS_AGENT_STOP_DATABASE": "/data/history.db"},
                **startup}}}
    _forbid_docker_sock(desired["services"][service])
    # SQLite sidecars inherit the secured database's mode. Preserve bounded
    # resources; do not disable seccomp, caps, or the container sandbox.
    atomic_write(override, json.dumps(desired, indent=2).encode())
    prefix = list(prepared.compose_prefix)
    if str(override) not in prefix:
        prefix += ["-f", str(override)]
    _run(run, [*prefix, "config", "--quiet"], "runtime_compose_validate", cwd=str(root), timeout=30)
    _run(run, ["/usr/bin/systemctl", "daemon-reload"], "runtime_systemd_reload", timeout=30)
    effective = _run(run, ["/usr/bin/systemctl", "show", "-p", "EnvironmentFiles", "--value", unit],
                     "runtime_executor_env_verify", timeout=10).decode()
    if not effective.strip() or not effective.strip().splitlines()[-1].startswith(str(executor_env) + " "):
        raise RuntimeDependencyError("runtime_executor_env_order")
    # Persist the override in the existing command list, not in unrelated Compose services.
    for key in ("start_commands", "stop_commands"):
        for i, argv in enumerate(config[key]):
            if len(argv) > 2 and argv[0] in ("docker", DOCKER) and argv[1] == "compose":
                action = "up" if key == "start_commands" else "stop"
                if action in argv and str(override) not in argv:
                    idx = argv.index(action)
                    config[key][i] = [*argv[:idx], "-f", str(override), *argv[idx:]]
    return {
        "compose_up": tuple([*prefix, "up", "-d", "--force-recreate", "--no-deps", "--no-build",
                             "--pull", "never", service]),
        "runtime_config_paths": tuple(str(item) for item in files),
        "created_runtime_configs": tuple(
            str(item) for index, item in enumerate(files)
            if not (Path(backup) / ("runtime-config-%s.bak" % index)).is_file()
        ),
    }


def restore_runtime_configs(backup, paths, *, run, atomic_write):
    """Roll back managed runtime env/drop-in/override files after a failed install."""
    backup = Path(backup)
    restored = []
    removed = []
    for index, raw in enumerate(paths):
        path = Path(raw)
        bak = backup / ("runtime-config-%s.bak" % index)
        if bak.is_file() and not bak.is_symlink():
            info = bak.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise RuntimeDependencyError("runtime_backup_untrusted")
            atomic_write(path, bak.read_bytes())
            restored.append(str(path))
            continue
        if path.exists() or path.is_symlink():
            path.unlink()
            removed.append(str(path))
    if any(str(path).endswith(".conf") for path in restored + removed):
        _run(run, ["/usr/bin/systemctl", "daemon-reload"], "runtime_rollback_systemd_reload", timeout=30)
    return {"restored": restored, "removed": removed}
