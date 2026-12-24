#!/usr/bin/env bash
# Application-version rollback wrapper for the Ubuntu NUC package.
# Does NOT mutate network devices. Requires an existing backup under backup_root.
# Verifies release checksum integrity before invoking the offline recovery helper.
set -euo pipefail

ROOT="${INFRAOPS_REPO:-/opt/infraops-auto}"
CONFIG="${INFRAOPS_DEPLOY_CONFIG:-/root/infraops-deploy.json}"
STATE_DIR="${INFRAOPS_DEPLOY_STATE:-/var/lib/infraops-deploy}"
BACKUP_ID="${1:-}"

if [[ -z "${BACKUP_ID}" ]]; then
  echo "usage: $0 <backup_id> <independently retained manifest SHA256>" >&2
  echo "list: ls -1 ${STATE_DIR}/backups" >&2
  exit 2
fi

if [[ ! -f "${ROOT}/deploy/release-checksums.json" ]]; then
  echo "error: missing ${ROOT}/deploy/release-checksums.json — refuse rollback without integrity pin" >&2
  exit 3
fi

python3 -B "${ROOT}/scripts/release_artifacts.py" --repo "${ROOT}" --verify

exec python3 -B "${ROOT}/scripts/nuc_rollback.py" \
  --config "${CONFIG}" --rollback "${BACKUP_ID}" \
  --manifest-sha256 "${2:?independent deployment.json SHA256 required}"
