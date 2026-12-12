#!/usr/bin/env bash
# Signed software install entrypoint. Freeze: do not run against production
# without explicit release authorization for the candidate SHA.
# Refuses install when preflight is not GO / when pending marker would be unsafe.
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

# Verify release checksums against the checked-out tree before any mutation.
python3 -B "${ROOT}/scripts/release_artifacts.py" --repo "${ROOT}" --verify

# Unified preflight (actionable codes). Deploy config may still be incomplete
# on a workstation; on NUC it must pass m610.
PREFLIGHT_JSON="$(mktemp)"
cleanup() { rm -f "${PREFLIGHT_JSON}"; }
trap cleanup EXIT

set +e
python3 -B "${ROOT}/scripts/production_preflight.py" \
  --repo "${ROOT}" \
  --candidate "${CANDIDATE}" \
  --deploy-config "${CONFIG}" \
  --production-config "${PROD_CFG}" \
  --authorization "${AUTH}" \
  --signers "${SIGNERS}" \
  --discover >"${PREFLIGHT_JSON}"
PRE_RC=$?
set -e
python3 - <<'PY' "${PREFLIGHT_JSON}" "${PRE_RC}"
import json, sys
path, rc = sys.argv[1], int(sys.argv[2])
report = json.load(open(path, encoding="utf-8"))
print(json.dumps({"decision": report.get("decision"), "actionable": report.get("actionable"), "rc": rc}, indent=2))
# Allow GO_SOFTWARE_ONLY only when operator explicitly opts into deploy after freeze lift.
decision = report.get("decision")
if decision == "GO":
    sys.exit(0)
if decision == "GO_SOFTWARE_ONLY" and __import__("os").environ.get("INFRAOPS_ALLOW_PRODUCTION_DEPLOY") == "1":
    sys.exit(0)
sys.exit(1)
PY

# Interactive signed apply — deploy.py refuses partial upgrades via pending marker.
python3 -B "${ROOT}/scripts/deploy.py" \
  --repo "${ROOT}" \
  --config "${CONFIG}" \
  --ref "${CANDIDATE}" \
  --authorization "${AUTH}" \
  --signers "${SIGNERS}" \
  --apply
