"""Operator-only emergency software rollback. Never rewind ledgers or restart workers."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import deploy
import restore_rehearsal
from scripts import runtime_dependencies


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def image_id(container):
    value = deploy.run(["/usr/bin/docker", "inspect", "--type", "container", "--format",
                        "{{.Image}}", "--", container], timeout=15).decode().strip()
    require(re.fullmatch("sha256:[0-9a-f]{64}", value), "unknown_image")
    return value


def capture(config, prepared, backup, config_path):
    previous = image_id(config["process_identity"]["agent"]["container_id"])
    config_data = Path(config_path).read_bytes()
    deploy.atomic_write(backup / "deploy-config.bak", config_data)
    return {"image_id": previous, "image_tag": prepared.image_name,
            "config_digest": deploy.digest(config_data)}


def verify_inventory(config, backup, manifest, config_path):
    previous = manifest["previous_runtime"]
    restore_rehearsal.verify_file(backup / "deploy-config.bak", previous["config_digest"])
    original = deploy.load_config(backup / "deploy-config.bak", persist_migration=False, discover=False)
    for field in ("agent_path", "executor_path", "state_path", "backup_root", "command_cwd",
                  "database_paths", "executor_ledger_paths"):
        require(config[field] == original[field], "host_layout_changed")
    paths = manifest["production_runtime_bind"]["runtime_config_paths"]
    digests = previous["runtime_hashes"]
    require(len(paths) == len(digests) == 4, "incomplete_runtime_backup")
    for i, (path, digest) in enumerate(zip(paths, digests)):
        item = backup / f"runtime-config-{i}.bak"
        if digest is None:
            require(not item.exists() and not item.is_symlink(), "unexpected_backup")
        else:
            restore_rehearsal.verify_file(item, digest)
        require(Path(path).is_absolute() and Path(path).resolve() == Path(path), "invalid_runtime_path")
    tag = previous["image_tag"]
    require(re.fullmatch(r"[a-z0-9][a-z0-9_.-]*(?::[A-Za-z0-9_.-]+)?", tag), "unsafe_tag")
    old_id = previous["image_id"]
    require(re.fullmatch("sha256:[0-9a-f]{64}", old_id), "invalid_previous_image")
    found = deploy.run(["/usr/bin/docker", "image", "inspect", "--format", "{{.Id}}", old_id],
                       timeout=15).decode().strip()
    require(found == old_id, "missing_previous_image")
    require(image_id(config["process_identity"]["agent"]["container_id"]) ==
            manifest["prepared_agent_image"]["id"], "candidate_image_drift")
    return paths


def rollback(config_path, backup_id, expected):
    require(os.geteuid() == 0 and sys.stdin.isatty(), "interactive_root_required")
    require(not any(os.getenv(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")),
            "local_docker_only")
    require(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", backup_id), "invalid_backup_id")
    config = deploy.load_config(config_path, persist_migration=False, discover=False)
    with deploy.ApplyLock(config):
        deploy.require_no_pending(config)
        backup = Path(config["backup_root"]) / backup_id
        state_path = restore_rehearsal.private(Path(config["state_path"]))
        state = json.loads(state_path.read_text())
        require(state["backup"] == str(backup), "latest_deployment_required")
        with tempfile.TemporaryDirectory(dir=backup.parent) as temp:
            restore_rehearsal.rehearsal(backup, Path(temp) / "report", expected, "database-0.sqlite")
        manifest = json.loads((backup / "deployment.json").read_text())
        require(manifest["commit"] == state["commit"], "state_mismatch")
        sources = deploy.installed_sources(config)
        require({k: deploy.digest(v) for k, v in sources.items()} == state["hashes"], "source_drift")
        paths = verify_inventory(config, backup, manifest, config_path)
        require(input("Stops services and leaves them stopped. Type ROLLBACK " + backup_id + "\n")
                == "ROLLBACK " + backup_id, "not_confirmed")
        marker = {"rollback_in_progress": True, "manual_reconciliation_required": True,
                  "backup": str(backup), "commit": manifest["commit"]}
        deploy.atomic_write(deploy.pending_path(config), json.dumps(marker).encode())
        deploy.disable_docker_restarts_for_quiescence(config)
        deploy.lifecycle(config, "stop_commands")
        deploy.observe_quiescence(config, stopped=True)
        for key in ("agent_path", "executor_path"):
            path = Path(config[key])
            deploy.atomic_write(path, (backup / (key + ".bak")).read_bytes(), path.stat())
        runtime_dependencies.restore_runtime_configs(backup, paths, run=deploy.run,
                                                     atomic_write=deploy.atomic_write)
        old = manifest["previous_runtime"]
        deploy.run(["/usr/bin/docker", "image", "tag", old["image_id"], old["image_tag"]], timeout=30)
        require({k: deploy.digest(v) for k, v in deploy.installed_sources(config).items()} ==
                manifest["hashes"], "rollback_source_mismatch")
        print("Previous software restored offline. Services remain stopped. Keep pending marker.")
        print("Reconcile database compatibility, config, container identity and ledgers before restart.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--rollback", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    rollback(args.config, args.rollback, args.manifest_sha256)
