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
LEGACY_DOCKERFILE = """FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY app.py /app/app.py
ENV PYTHONDONTWRITEBYTECODE=1
CMD ["python", "app.py"]
"""
MANAGED_DOCKERFILE = LEGACY_DOCKERFILE.replace(
    "COPY app.py /app/app.py",
    "COPY requirements.txt /app/requirements.txt\n"
    "RUN python -m pip install --no-cache-dir -r /app/requirements.txt && python -m pip check\n"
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
    if dockerfile.read_text(encoding="utf-8").strip() not in (
        LEGACY_DOCKERFILE.strip(), MANAGED_DOCKERFILE.strip(),
        MANAGED_DOCKERFILE.replace("python -m pip install", "pip install")
        .replace(" && python -m pip check", "").strip(),
    ):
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
    iid = Path(work) / "runtime-image.id"
    _run(run, [DOCKER, "build", "--iidfile", str(iid), str(context)],
         "docker_build", timeout=1200)
    image = iid.read_text(encoding="utf-8").strip()
    if not IMAGE_ID.fullmatch(image):
        raise RuntimeDependencyError("docker_image_id_invalid")
    # No production mounts, env, secrets, sockets or network; never run app.py.
    check = (IMPORTS + "; import hashlib, pathlib; p=pathlib.Path('/app/app.py'); "
             "data=p.read_bytes(); assert hashlib.sha256(data).hexdigest()==" + repr(expected)
             + "; compile(data, str(p), 'exec'); print('RUNTIME DEPENDENCIES OK')")
    isolated = [DOCKER, "run", "--rm", "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--user", "65534:65534", "--entrypoint", "python", image]
    _run(run, [*isolated, "-B", "-c", check], "docker_import_smoke_test", timeout=90)
    _run(run, [*isolated, "-m", "pip", "check"], "docker_pip_check", timeout=90)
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


def start_prepared_agent(config, prepared, *, run):
    """After the durable candidate-start boundary, use tested image, never rebuild."""
    _run(run, [DOCKER, "image", "tag", prepared.image_id, prepared.image_name],
         "docker_promote_verified_image", timeout=30)
    for argv in config["start_commands"]:
        if len(argv) > 3 and argv[0] in ("docker", DOCKER) and argv[1] == "compose" and "up" in argv:
            command = prepared.compose_up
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
