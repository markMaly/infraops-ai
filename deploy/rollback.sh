#!/usr/bin/env bash
# Application-version rollback wrapper for the Ubuntu NUC package.
# Does NOT mutate network devices. Requires an existing backup under backup_root.
set -euo pipefail

ROOT="${INFRAOPS_REPO:-/opt/infraops-auto}"
CONFIG="${INFRAOPS_DEPLOY_CONFIG:-/root/infraops-deploy.json}"
STATE_DIR="${INFRAOPS_DEPLOY_STATE:-/var/lib/infraops-deploy}"
BACKUP_ID="${1:-}"

if [[ -z "${BACKUP_ID}" ]]; then
  echo "usage: $0 <backup_id>" >&2
  echo "list: ls -1 ${STATE_DIR}/backups" >&2
  exit 2
fi

python3 -B "${ROOT}/scripts/deploy.py" \
  --repo "${ROOT}" \
  --config "${CONFIG}" \
  --rollback "${BACKUP_ID}"
