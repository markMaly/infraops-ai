#!/usr/bin/env bash
# Host wrapper: feed the standalone backup CLI into the running agent container.
# Works on frozen Exact (no image rebuild): python - reads this script on stdin,
# so the container does not need a copy of mikrotik_daily_backup.py.
set -euo pipefail

CONTAINER="${INFRAOPS_MIKROTIK_BACKUP_CONTAINER:-infraops-ai-agent-1}"
SCRIPT="${INFRAOPS_MIKROTIK_BACKUP_SCRIPT:-/opt/infraops-auto/scripts/mikrotik_daily_backup.py}"
PYTHON="${INFRAOPS_MIKROTIK_BACKUP_PYTHON:-/usr/bin/python}"

if [[ ! -f "${SCRIPT}" ]]; then
  echo "error: backup script missing: ${SCRIPT}" >&2
  exit 4
fi
if [[ "${SCRIPT}" == *app.py ]]; then
  echo "error: refusing to execute app.py as backup CLI" >&2
  exit 4
fi

exec_args=(/usr/bin/docker exec -i)
# systemd EnvironmentFile sets this on the host. docker exec does not inherit it.
if [[ -n "${INFRAOPS_MIKROTIK_BACKUP_DEVICES:-}" ]]; then
  exec_args+=(-e INFRAOPS_MIKROTIK_BACKUP_DEVICES)
fi
exec_args+=(-- "${CONTAINER}" "${PYTHON}" -B - --backup-root /data/daily-backups --database /data/history.db)
if [[ $# -gt 0 ]]; then
  exec_args+=("$@")
fi
exec "${exec_args[@]}" < "${SCRIPT}"
