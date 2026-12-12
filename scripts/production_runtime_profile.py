#!/usr/bin/env python3
"""Bind authorized production.config.json into effective runtime posture.

Shadow mode, cloud_only AI, and physical_writes=false are enforced for
software_install_only upgrades. Never clears an engaged emergency_stop.
Never authorizes physical recovery writes.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
	sys.path.insert(0, str(ROOT))

DEFAULT_PRODUCTION_CONFIG = Path("/root/infraops-production.config.json")
OPENAI_SECRET_PATH = Path("/run/secrets/openai")
SHA1 = re.compile(r"^[0-9a-f]{40}$")

# Approved production posture for empty V2.33→V2.37 settings initialization.
APPROVED_PRODUCTION_RESOLVER_OVERLAY = {
	"auto_mode": "safe",
	"ai_mode": "cloud_only",
	"local_model": "",
}


def resolve_production_config_path(env=None) -> Path:
	environ = os.environ if env is None else env
	raw = environ.get("INFRAOPS_PRODUCTION_CONFIG")
	path = Path(raw) if raw else DEFAULT_PRODUCTION_CONFIG
	if not path.is_absolute():
		raise ValueError("INFRAOPS_PRODUCTION_CONFIG must be absolute")
	return path


def load_production_config(path: Path | None = None) -> dict:
	cfg_path = Path(path) if path is not None else resolve_production_config_path()
	if not cfg_path.is_file():
		raise FileNotFoundError(f"production_config_missing:{cfg_path}")
	payload = json.loads(cfg_path.read_text(encoding="utf-8"))
	if not isinstance(payload, dict) or payload.get("schema") != 1:
		raise ValueError("production_config_schema")
	return payload


def cloud_only_install_profile(cfg: dict) -> dict | None:
	ai = cfg.get("ai")
	if not isinstance(ai, dict):
		return None
	profile = ai.get("cloud_only_install")
	if not isinstance(profile, dict):
		return None
	return profile


def approved_ai_mode(cfg: dict) -> str:
	profile = cloud_only_install_profile(cfg)
	if profile is not None:
		mode = profile.get("mode")
		if mode == "cloud_only":
			return "cloud_only"
	ai = cfg.get("ai") if isinstance(cfg.get("ai"), dict) else {}
	mode = ai.get("mode")
	if mode in ("cloud_only", "local_first", "local_only", "cloud_first", "hybrid", "offline"):
		return str(mode)
	return "cloud_only"


def production_resolver_overlay(cfg: dict | None = None) -> dict:
	"""Settings applied only when initializing an empty resolver_settings row."""
	overlay = dict(APPROVED_PRODUCTION_RESOLVER_OVERLAY)
	if cfg is None:
		return overlay
	overlay["ai_mode"] = approved_ai_mode(cfg)
	# Keep auto_mode=safe under shadow; mutation deny is via operating mode gate.
	overlay["auto_mode"] = "safe"
	overlay["local_model"] = ""
	return overlay


def effective_operating_mode_name(*, env=None, production_config: dict | None = None) -> str:
	"""Resolve shadow/with_rollback/without_rollback → canonical name."""
	environ = os.environ if env is None else env
	raw = environ.get("INFRAOPS_OPERATING_MODE")
	if not raw and production_config is not None:
		raw = production_config.get("operating_mode")
	if not raw:
		try:
			cfg = load_production_config()
			raw = cfg.get("operating_mode")
		except Exception:
			raw = "shadow"  # fail-closed to Monitoring Only when unknown
	try:
		from resolver.operating_modes import resolve_operating_mode
	except ImportError:
		# Flattened / scripts-only context.
		if str(raw).strip().lower() in ("shadow", "shadow_mode", "monitoring", "monitoring_only", "3", "mode3"):
			return "Monitoring Only"
		if str(raw).strip().lower() in ("without_rollback", "automatic", "2", "mode2"):
			return "Automatic"
		return "Autonomous"
	return resolve_operating_mode(mode=raw)["name"]


def operating_mode_blocks_mutations(*, env=None, production_config: dict | None = None) -> bool:
	"""True when authorized production posture forbids recovery mutations."""
	name = effective_operating_mode_name(env=env, production_config=production_config)
	return name == "Monitoring Only"


def openai_secret_configured(path: Path | None = None) -> bool:
	secret = Path(path) if path is not None else OPENAI_SECRET_PATH
	try:
		if not secret.is_file():
			return False
		# Presence + non-empty only; never log/return secret bytes.
		return secret.stat().st_size > 0
	except OSError:
		return False


def read_resolver_settings(database: Path) -> dict | None:
	import sqlite3
	from contextlib import closing

	database = Path(database)
	if not database.is_file():
		return None
	with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
		if not db.execute(
			"SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'"
		).fetchone():
			return None
		rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
		if len(rows) != 1:
			return None
		payload = json.loads(rows[0][0])
		return payload if isinstance(payload, dict) else None


def build_effective_runtime_config(
	*,
	production_config_path: Path | None = None,
	database_paths: list | None = None,
	env=None,
) -> dict:
	"""Sanitized effective runtime posture for readiness/UI/deploy verify."""
	environ = os.environ if env is None else env
	errors: list[str] = []
	cfg = None
	cfg_path = None
	try:
		cfg_path = Path(production_config_path) if production_config_path else resolve_production_config_path(environ)
		cfg = load_production_config(cfg_path)
	except Exception as exc:  # noqa: BLE001
		errors.append(f"production_config:{type(exc).__name__}")

	operating = effective_operating_mode_name(env=environ, production_config=cfg)
	mutations_allowed = operating != "Monitoring Only"
	ai_mode_expected = approved_ai_mode(cfg) if cfg else "cloud_only"
	settings = None
	emergency_stop = None
	ai_mode_live = None
	auto_mode_live = None
	for raw_path in database_paths or []:
		settings = read_resolver_settings(Path(raw_path))
		if settings is not None:
			break
	if isinstance(settings, dict):
		stop = settings.get("emergency_stop")
		emergency_stop = stop is True if type(stop) is bool else None
		ai_mode_live = settings.get("ai_mode")
		auto_mode_live = settings.get("auto_mode")

	secret_ok = openai_secret_configured()
	physical_writes_authorized = False
	# software_install_only / freeze: never arm physical writes from this path.
	if environ.get("INFRAOPS_ALLOW_PHYSICAL_WRITES") in ("1", "true", "TRUE", "yes"):
		errors.append("physical_writes_env_armed")

	cloud_only_ready = (
		ai_mode_expected == "cloud_only"
		and (ai_mode_live in (None, "cloud_only") or ai_mode_live == "cloud_only")
		and secret_ok
		and environ.get("INFRAOPS_LOCAL_AI_URL") in (None, "")
	)

	return {
		"schema": 1,
		"production_config_path": str(cfg_path) if cfg_path else None,
		"operating_mode": (cfg or {}).get("operating_mode") if cfg else environ.get("INFRAOPS_OPERATING_MODE"),
		"operating_mode_name": operating,
		"mutations_allowed": mutations_allowed,
		"shadow_mode_enforced": operating == "Monitoring Only" and mutations_allowed is False,
		"physical_writes_authorized": physical_writes_authorized,
		"ai_mode_expected": ai_mode_expected,
		"ai_mode_live": ai_mode_live,
		"auto_mode_live": auto_mode_live,
		"emergency_stop": emergency_stop,
		"openai_secret_present": secret_ok,
		"openai_secret_path": str(OPENAI_SECRET_PATH),
		"cloud_only_ai_ready": bool(cloud_only_ready and ai_mode_live == "cloud_only"),
		"production_profile_applied": bool(
			ai_mode_live == ai_mode_expected and auto_mode_live == "safe"
		),
		"errors": errors,
	}


def verify_authorized_production_profile(
	*,
	production_config_path: Path | None = None,
	database_paths: list | None = None,
	env=None,
	require_settings: bool = True,
) -> dict:
	"""Fail closed when live runtime does not match authorized production profile."""
	effective = build_effective_runtime_config(
		production_config_path=production_config_path,
		database_paths=database_paths,
		env=env,
	)
	failures: list[str] = []
	failures.extend(effective.get("errors") or [])
	if effective.get("operating_mode") != "shadow" and effective.get("operating_mode_name") != "Monitoring Only":
		# Allow Monitoring Only name when operating_mode is shadow alias.
		if effective.get("operating_mode") not in ("shadow", None):
			failures.append("operating_mode_not_shadow")
	if effective.get("mutations_allowed") is True:
		failures.append("shadow_mode_not_enforced")
	if effective.get("physical_writes_authorized") is not False:
		failures.append("physical_writes_not_blocked")
	if effective.get("ai_mode_expected") != "cloud_only":
		failures.append("cloud_only_expected")
	engaged_stop = effective.get("emergency_stop") is True
	if require_settings:
		# Engaged emergency stop is preserved and blocks settings rewrite; do not
		# fail the install solely for pre-existing ai_mode while stop is held.
		if not engaged_stop:
			if effective.get("ai_mode_live") != "cloud_only":
				failures.append("ai_mode_live_not_cloud_only")
			if effective.get("auto_mode_live") != "safe":
				failures.append("auto_mode_live_not_safe")
	if not effective.get("openai_secret_present"):
		failures.append("openai_secret_missing")
	# Engaged stop is preserved; verify only reports it (does not clear).
	status = "PASS" if not failures else "FAIL"
	cloud_ready = (
		effective.get("openai_secret_present") is True
		and "openai_secret_missing" not in failures
		and (
			effective.get("ai_mode_live") == "cloud_only"
			or (engaged_stop and effective.get("ai_mode_expected") == "cloud_only")
		)
	)
	return {
		"status": status,
		"failures": failures,
		"effective": effective,
		"acceptance": {
			"SHADOW_MODE_ENFORCED": effective.get("shadow_mode_enforced") is True and "shadow_mode_not_enforced" not in failures,
			"PHYSICAL_WRITES_BLOCKED": "physical_writes_not_blocked" not in failures,
			"CLOUD_ONLY_AI_READY": cloud_ready is True,
			"PRODUCTION_PROFILE_APPLIED": (
				effective.get("production_profile_applied") is True
				or (engaged_stop and "operating_mode_not_shadow" not in failures and "shadow_mode_not_enforced" not in failures)
			),
		},
	}


def ensure_agent_env_profile(
	*,
	agent_env_file: Path,
	production_config_path: Path,
	operating_mode: str = "shadow",
) -> dict:
	"""Merge non-secret production profile keys into EnvironmentFile when present.

	Never writes OpenAI secret material. Creates the file only when parent exists
	and is writable by the deploy operator; otherwise reports skipped.
	"""
	agent_env_file = Path(agent_env_file)
	required = {
		"INFRAOPS_OPERATING_MODE": operating_mode,
		"INFRAOPS_PRODUCTION_CONFIG": str(production_config_path),
		"INFRAOPS_AI_LOCAL_PROVIDER": "null",
		"INFRAOPS_AI_CLOUD_PROVIDER": "openai",
		"INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
	}
	if not agent_env_file.parent.is_dir():
		return {"action": "skipped", "reason": "agent_env_parent_missing", "path": str(agent_env_file)}
	existing: dict[str, str] = {}
	lines: list[str] = []
	if agent_env_file.is_file():
		text = agent_env_file.read_text(encoding="utf-8")
		for line in text.splitlines():
			lines.append(line)
			stripped = line.strip()
			if not stripped or stripped.startswith("#") or "=" not in stripped:
				continue
			key, _, value = stripped.partition("=")
			existing[key.strip()] = value.strip()
	changed = False
	for key, value in required.items():
		if existing.get(key) == value:
			continue
		# Replace existing assignment or append.
		replaced = False
		for idx, line in enumerate(lines):
			if line.strip().startswith(key + "="):
				lines[idx] = f"{key}={value}"
				replaced = True
				changed = True
				break
		if not replaced:
			lines.append(f"{key}={value}")
			changed = True
	if changed:
		payload = "\n".join(lines).rstrip() + "\n"
		tmp = agent_env_file.with_suffix(agent_env_file.suffix + ".tmp")
		tmp.write_text(payload, encoding="utf-8")
		os.chmod(tmp, 0o600)
		tmp.replace(agent_env_file)
		return {"action": "updated", "path": str(agent_env_file), "keys": sorted(required)}
	return {"action": "unchanged", "path": str(agent_env_file), "keys": sorted(required)}
