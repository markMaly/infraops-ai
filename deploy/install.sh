#!/usr/bin/env bash
# Signed software install entrypoint (interactive). Freeze: do not run against
# production without explicit release authorization for the candidate SHA.
set -euo pipefail

ROOT="${INFRAOPS_REPO:-/opt/infraops-auto}"
CONFIG="${INFRAOPS_DEPLOY_CONFIG:-/root/infraops-deploy.json}"
AUTH="${INFRAOPS_RELEASE_AUTH:-/root/infraops-release-authorization.json}"
SIGNERS="${INFRAOPS_SIGNERS:-/etc/infraops-allowed-signers}"
CANDIDATE="${1:-}"

if [[ -z "${CANDIDATE}" ]]; then
  echo "usage: $0 <candidate_sha>" >&2
  exit 2
fi

python3 -B "${ROOT}/scripts/m610_deployment_readiness.py" \
  --repo "${ROOT}" \
  --config "${CONFIG}" \
  --candidate "${CANDIDATE}" \
  --authorization "${AUTH}" \
  --signers "${SIGNERS}"

python3 -B "${ROOT}/scripts/deploy.py" \
  --repo "${ROOT}" \
  --config "${CONFIG}" \
  --ref "${CANDIDATE}" \
  --authorization "${AUTH}" \
  --signers "${SIGNERS}"
