# §16 — Deployment tooling bootstrap (docs only)

**Do not execute on the production NUC during this assignment.**  
This procedure upgrades the *deployment machinery* (auto_deploy scripts, systemd units, signers path) before a controlled software install.

## Signers path discrepancy (resolve before apply)

| Source | Path |
|--------|------|
| `deploy/systemd/infraops-auto-deploy.service` | `/etc/infraops-allowed-signers` |
| Historical runbook examples | `/root/infraops-allowed-signers` |

**Canonical for timer/service apply:** `/etc/infraops-allowed-signers` (matches the unit `ExecStart`).

### Discovery procedure (read-only)

```bash
# 1) What the installed unit actually runs
systemctl cat infraops-auto-deploy.service | sed -n 's/.*--signers //p'

# 2) What files exist (do not invent a path)
ls -la /etc/infraops-allowed-signers /root/infraops-allowed-signers 2>/dev/null || true

# 3) Ownership / mode evidence
stat -c '%n uid=%u mode=%a nlink=%h' /etc/infraops-allowed-signers 2>/dev/null || true
```

Operator rule: the path passed to `--signers` in manual preflight **must match** the unit. Prefer `/etc/infraops-allowed-signers`. If only `/root/...` exists, copy under root-owned `/etc/` with mode `0600` and update docs/config together — do not leave dual live paths.

## Safe tooling upgrade path (ordered)

1. **Prevent old machinery from applying an unaccepted revision**
   - `systemctl stop infraops-auto-deploy.timer infraops-auto-deploy.service`
   - Confirm no pending marker: `test ! -e /var/lib/infraops-deploy/state.json.pending`
   - Ensure Emergency Stop policy matches operator intent (engaged stop is OK for software install).

2. **Inventory current checkout**
   - `cd /opt/infraops-auto && git rev-parse HEAD && git status --porcelain`
   - Record `scripts/auto_deploy.py`, `scripts/deploy.py`, `scripts/deployment_gates.py`, `scripts/release_authorization.py` SHA-256 digests.

3. **Verify candidate tooling offline**
   - Fetch the authorized candidate into a throwaway worktree (not live apply).
   - Run: `python3 -B scripts/m610_deployment_readiness.py ... --preflight` path via `deploy.py --preflight-only` with matching `--signers` + `--authorization`.
   - Abort unless `decision=GO`.

4. **Install trusted tooling**
   - Only after authorization file pins the exact SHA.
   - Preserve ownership: root-owned scripts under `/opt/infraops-auto`, mode `0644` (or existing hardened modes).
   - Install/refresh unit files from `deploy/systemd/` then `systemctl daemon-reload`.

5. **Validate systemd unit changes**
   - `systemctl cat infraops-auto-deploy.service` must show:
     - `--signers /etc/infraops-allowed-signers`
     - `--authorization /root/infraops-release-authorization.json`
     - `WorkingDirectory=/opt/infraops-auto`
   - `systemd-analyze verify deploy/systemd/infraops-auto-deploy.service` (from checkout) when available.

6. **Validate release authorization mechanism**
   - Authorization file schema from `scripts/release_authorization.py`.
   - Scope must be `software_install_only`; `physical_writes` must be `false`.

7. **Read-only preflight (no lifecycle)**
   - Use the updated `m610_deployment_readiness.py` / `deploy.py --preflight-only`.
   - Include Ubuntu 24.04 platform contract (AUD-008) and signature verification.

8. **Permit controlled deployment**
   - Only with interactive `deploy.py --apply` or timer start **after** steps 1–7 pass.
   - This document does **not** authorize that step.

## Related paths

| Item | Path |
|------|------|
| Auto-deploy checkout | `/opt/infraops-auto` |
| Deploy config | `/root/infraops-deploy.json` |
| Release authorization | `/root/infraops-release-authorization.json` |
| Allowed signers (canonical) | `/etc/infraops-allowed-signers` |
| Deploy state | `/var/lib/infraops-deploy/state.json` |

## Inventory before editing deploy config (no placeholders)

```bash
python3 -B /opt/infraops-auto/scripts/nuc_discovery.py | tee /root/infraops-nuc-inventory.json
python3 -B /opt/infraops-auto/scripts/deploy.py --example-config > /tmp/infraops-deploy.example.json
# Copy only discovered absolute paths into /root/infraops-deploy.json.
# Required process_identity.agent/executor.unit values must match enrolled systemd units.
```

Manual apply always includes `--signers`:

```bash
python3 -B /opt/infraops-auto/scripts/deploy.py \
  --repo /opt/infraops-auto \
  --config /root/infraops-deploy.json \
  --ref "$CANDIDATE" \
  --authorization /root/infraops-release-authorization.json \
  --signers /etc/infraops-allowed-signers \
  --apply
```
