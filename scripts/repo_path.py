"""Ensure the repository root is importable when scripts/ is sys.path[0].

install.sh and systemd units execute ``python3 …/scripts/<name>.py`` directly, so
sys.path[0] becomes ``…/scripts`` and ``import resolver`` fails unless the repo
root is inserted. Do not rely on interactive PYTHONPATH.
"""
from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]


def repo_root() -> Path:
	return _REPO_ROOT


def ensure_repo_root_on_sys_path() -> Path:
	root = str(_REPO_ROOT)
	if root not in sys.path:
		sys.path.insert(0, root)
	return _REPO_ROOT
