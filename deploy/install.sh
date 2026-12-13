#!/usr/bin/env bash
# One-click signed software install. All preflight lives inside deploy.py.
# Freeze: do not run against production without explicit release authorization.
set -euo pipefail

ROOT="${INFRAOPS_REPO:-/opt/infraops-auto}"
CONFIG="${INFRAOPS_DEPLOY_CONFIG:-/root/infraops-deploy.json}"
AUTH="${INFRAOPS_RELEASE_AUTH:-/root/infraops-release-authorization.json}"
SIGNERS="${INFRAOPS_SIGNERS:-/etc/infraops-allowed-signers}"
PROD_CFG="${INFRAOPS_PRODUCTION_CONFIG:-/root/infraops-production.config.json}"
CANDIDATE="${1:-}"

if [[ -z "${CANDIDATE}" ]]; then
  echo "usage: $0 <candidate_sha>" >&2
  exit 2
fi
if [[ ! "${CANDIDATE}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "error: candidate must be a 40-character lowercase SHA1" >&2
  exit 2
fi

# Single entrypoint: unified preflight + signed exact-SHA apply (unattended-capable).
# deploy.py verifies release checksums, auth/signers, bootstraps missing host
# dependencies, runs unified preflight, then builds and smoke-tests the exact
# candidate Docker image before stopping production services.
# Recovered already-running pending candidates use deploy.py
# --finalize-running-candidate (never this script; no restart/rebuild).
EXTRA_ARGS=()
if [[ "${INFRAOPS_REQUIRE_INTERACTIVE_CONFIRM:-0}" == "1" ]]; then
  EXTRA_ARGS+=(--require-interactive-confirm)
fi
exec python3 -B "${ROOT}/scripts/deploy.py" \
  --repo "${ROOT}" \
  --config "${CONFIG}" \
  --ref "${CANDIDATE}" \
  --authorization "${AUTH}" \
  --signers "${SIGNERS}" \
  --production-config "${PROD_CFG}" \
  --discover \
  --apply \
  "${EXTRA_ARGS[@]}"
