# JARVIS 3.0 NUC operator handover

**HOLD.** Do not run deployment or issue approvals for a PR build. Each block below is a separate operator action. Stop on any error or mismatch. Use a private root Bash terminal, Python 3.11+ with locked dependencies, local Docker, an enrolled Git signer and recent /usr/bin/gh. Use a clean independently verified checkout on each host. Keep physical writes frozen and production device registries empty throughout. No secrets in shell history, checkout, CI or PR. Preserve the previous Docker image and all ledgers.

## Read-only inventory and session setup

```bash
set -euo pipefail
umask 077
cd /opt/infraops-auto
R=/root/infraops-release
DB=/opt/infraops-ai/data/history.db
C=/root/infraops-readiness.json
git status --short
git rev-parse HEAD
python3 -B scripts/release_artifacts.py --verify
systemctl show infraops-auto-deploy.{timer,service} -p ActiveState -p SubState
hostname
```

## Writes private configuration and backups

Use the enrolled paths. Provision once. Edit the example with real least-privilege endpoints and identities. Require trusted TLS for credentials. Only unauthenticated loopback monitoring can use HTTP. Use RouterOS board-name and HC3 serial. Starlink and Teltonika require existing HTTPS telemetry exporters reporting device_id, healthy status and observed_at in Unix seconds within 180 seconds. Missing exporters block acceptance. Do not enable router control to satisfy a probe.

```bash
install -d -m700 "$R" "$R/staging" /etc/infraops-release /var/lib/infraops-checks /opt/infraops-ai/.storage-probe
test ! -e "$C"
install -m600 deploy/nuc-readiness.example.json "$C"
B=/var/lib/infraops-checks/backup-$(date -u +%Y%m%dT%H%M%SZ).sqlite
python3 -B scripts/sqlite_backup.py "$DB" "$B"
echo "$B"
read -rp 'Retained SHA256 from verified backup: ' SUM
python3 -B scripts/sqlite_backup.py "$B" --verify-sha256 "$SUM"
python3 -B scripts/sqlite_recovery_prepare.py "$B" "$B.rehearsal" --sha256 "$SUM"
nano "$C"
```

Record B and SUM in the config, retain the digest separately and escrow an encrypted off-host copy. Back up every other enrolled database to separate new destinations. Rehearse migrations against copies before authorizing installation. Never substitute a backup for live authorization or execution evidence.

## Read-only environment and live checks

Use a quiescent database with no active journal. A busy database requires a separate maintenance window. Do not delete sidecars. Repeat after installation. Review resource headroom against actual archive, extraction, backup and retention sizes.

```bash
python3 -B scripts/nuc_readiness.py preflight
python3 -B scripts/nuc_readiness.py live
```

## Writes only temporary scratch data

Run off peak. This writes 32 MiB to a new temporary file on the database filesystem, syncs and verifies it. Compare latency with the site's approved baseline. No device-level writes or performance waiver.

```bash
python3 -B scripts/nuc_readiness.py storage
```

## Writes encrypted keys on separate custodian machines

Each of three different people runs this once on a separate protected host for their own role. Use unique strong passphrases from secure custody. Exchange only public PEMs via authenticated transfer. Independently compare fingerprints on all hosts.

```bash
umask 077
R=/root/infraops-release
install -d -m700 "$R" /etc/infraops-release
read -rp 'Own role (provenance, acceptance or operator): ' ROLE
case "$ROLE" in provenance|acceptance|operator) ;; *) exit 1 ;; esac
test ! -e "$R/$ROLE.pem" && test ! -e "$R/$ROLE.pub" || exit 1
openssl genpkey -algorithm ED25519 -aes-256-cbc -out "$R/$ROLE.pem"
openssl pkey -in "$R/$ROLE.pem" -pubout -out "$R/$ROLE.pub"
sha256sum "$R/$ROLE.pub"
```

## Writes NUC trust roots and one-time ledger

After enrolling the three mode 0600 public files, compare each with its custodian. Distribute the resulting root file unchanged to the same absolute path on each signing host, privately and with independent checksum verification. Never reset a lost ledger. Stop release operations for revocation, mark the affected key revoked in key_policy, rotate through fresh reviewed enrollment and invalidate pending decisions.

```bash
sha256sum "$R"/{provenance,acceptance,operator}.pub
python3 -B scripts/nuc_release.py register "$R" --days 90
sha256sum /etc/infraops-release/trust-roots.json
PYTHONPATH=scripts python3 -B -c 'from authorization_ledger import AuthorizationLedger; from pathlib import Path; AuthorizationLedger.initialize(Path("/root/infraops-release/ledger.sqlite"))'
```

## Read-only release identity checks on each host

Only after separately approved integration to main and fresh passing main push workflows. Verify SHA, tree, image and hostname against independently retained review evidence. Require trusted Git signature verification under site policy. Use read-only GitHub access. Do not use CI-provided private keys.

```bash
read -rp 'Approved main SHA: ' SHA
read -rp 'Approved tree: ' TREE
read -rp 'Tested image ID including sha256 prefix: ' IMAGE
read -rp 'Enrolled NUC hostname: ' TARGET
test "$SHA" = "$(git rev-parse HEAD)"
test "$SHA" = "$(git ls-remote origin refs/heads/main | cut -f1)"
test "$TREE" = "$(git rev-parse 'HEAD^{tree}')"
test -z "$(git status --porcelain)"
git verify-commit "$SHA"
read -rsp 'Read-only GitHub token: ' GH_TOKEN
echo
export GH_TOKEN
args=(--source "$SHA" --tree "$TREE" --image "$IMAGE")
```

## Writes private evidence and signed decisions

On provenance host only, use a fresh directory for incoming downloads. Verify artifact digests against GitHub and confirm the archive attestation. Keep prior decisions archived outside the working directory. Never overwrite an existing decision.

```bash
read -rp 'Reviewed resolver-tests main run ID: ' RUN
mkdir -m700 "$R/incoming"
for name in trusted-release-provenance-final v2381-tested-docker-archive; do
  gh run download "$RUN" -R markMaly/infraops-ai -n "$name" -D "$R/incoming/$name"
done
for file in "$R/incoming/trusted-release-provenance-final/trusted-release-provenance.json" "$R/incoming/v2381-tested-docker-archive/infraops-ai-2.38.1-remount.docker.tar.gz"; do
  test ! -e "$R/${file##*/}"
  install -m600 "$file" "$R/"
done
python3 -B scripts/nuc_release.py provenance "${args[@]}" --key "$R/provenance.pem"
unset GH_TOKEN
```

Transfer build.json to the independent acceptance host. Review actual CI, scan findings, archive, staging, rollback and NUC evidence before signing. HOLD if any requirement is unresolved.

```bash
read -rp 'Independent approval record and evidence reference: ' REVIEW
test -n "$REVIEW"
python3 -B scripts/nuc_release.py acceptance "${args[@]}" --key "$R/acceptance.pem" --review "$REVIEW"
unset GH_TOKEN
```

Transfer build.json and acceptance.json to the operator host. Only with explicit change approval issue the single-use 30-minute decision.

```bash
python3 -B scripts/nuc_release.py operator "${args[@]}" --key "$R/operator.pem" --target "$TARGET"
unset GH_TOKEN
```

## Mutates NUC only in an authorized deployment window

Transfer the archive, build.json, acceptance.json and approval.json into R as root-owned 0600 files. Keep the systemd timer paused until a separate reviewed automation decision. An active service must finish before continuing. The legacy software authorization alone cannot admit this package. Do not export the freeze lift globally or change physical permissions.

```bash
test "$TARGET" = "$(hostname)"
systemctl stop infraops-auto-deploy.timer
test "$(systemctl show infraops-auto-deploy.service -p ActiveState --value)" = inactive
python3 -B scripts/nuc_readiness.py preflight
python3 -B scripts/nuc_readiness.py live
python3 -B - "$SHA" "$TREE" "$IMAGE" "$TARGET" <<'PY'
import json,sys
with open('/root/infraops-release/expected.json','x') as out:
    json.dump(dict(zip(('source_sha','git_tree_sha','image_id','target'),sys.argv[1:])),out)
PY
read -rp 'Authorized operator identity: ' OP
python3 -B scripts/release_authorization.py write --path /root/infraops-release-authorization.json --commit "$SHA" --operator "$OP" --scope software_install_only
INFRAOPS_ALLOW_PRODUCTION_DEPLOY=1 INFRAOPS_REQUIRE_INTERACTIVE_CONFIRM=1 bash deploy/install.sh "$SHA"
unset GH_TOKEN
```

Retain the final backup ID and manifest SHA256 independently. A failed or interrupted installation requires pending-state reconciliation and fresh approval. Never replay a decision.

## Read-only post-deployment

Confirm the actual enrolled container image matches IMAGE and inspect dashboards, alerts and read-only routes. Use the site's authenticated health endpoints if protected. Any failure blocks acceptance.

```bash
curl -fsS --max-time 10 http://127.0.0.1:8090/health
curl -fsS --max-time 10 http://127.0.0.1:8090/ready
python3 -B scripts/nuc_readiness.py preflight
python3 -B scripts/nuc_readiness.py live
```

## Writes rehearsal copy, then emergency offline rollback only after approval

For the latest completed package installation only. Confirm database-0 is the enrolled agent database. Do not proceed if a pending deployment exists. Keep the timer stopped.

```bash
read -rp 'Retained backup ID: ' ID
read -rp 'Retained final deployment.json digest: ' DIGEST
python3 -B scripts/restore_rehearsal.py "/var/lib/infraops-deploy/backups/$ID" "$R/rehearsal-$ID" --manifest-sha256 "$DIGEST" --agent-database database-0.sqlite
```

The following stops services, restores software and runtime configuration and retags the previous local image. It leaves services stopped with a pending marker. No automatic database rewind or worker restart. Reconcile schema, container identity, deploy configuration, ledger continuity and uncertain operations under incident control before any restart.

```bash
bash deploy/rollback.sh "$ID" "$DIGEST"
```
