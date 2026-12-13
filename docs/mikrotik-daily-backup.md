# MikroTik scheduled backup (BUG-V238-PROD-001)

Do **not** run `python -c 'import app; app.daily_backup()'`. Frozen V2.38 Exact
`app.py` (`sha256:b838674e…` inside image `sha256:f98a2ed9…`) constructs
`ThreadingHTTPServer` at **module level**. Import either raises
`OSError: [Errno 98] Address already in use` (agent already bound) or blocks in
`serve_forever` and never calls `daily_backup`.

Supported CLI: `scripts/mikrotik_daily_backup.py`. It does not import `app`,
does not start HTTP or workers, and writes only `/data/daily-backups/<device>/*.rsc`
plus an optional `audit` row. Device SSH is Paramiko inside the container
(Exact has no `/usr/bin/ssh`). `INFRAOPS_MIKROTIK_BACKUP_DEVICES` from the host
env file is passed with `docker exec -e`.

This does **not** rebuild, rebind, or docker-build Exact. Host git checkout of
this commit is enough; the wrapper pipes the script into the running container.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Every enrolled device wrote a non-empty `.rsc` |
| 1 | One or more device errors (partial artifacts may exist) |
| 2 | Empty: no successful artifact |
| 3 | Overall deadline truncated the job |
| 4 | Configuration / missing script |
| 5 | Unexpected exception |

## Systemd (preferred: migrate legacy v27)

After this tree is at `/opt/infraops-auto` (no image change):

```bash
install -d -m 0755 /etc/systemd/system/infraops-backup-v27.service.d
install -m 0644 /opt/infraops-auto/deploy/systemd/infraops-backup-v27.service.d/override.conf \
  /etc/systemd/system/infraops-backup-v27.service.d/override.conf
install -m 0644 /opt/infraops-auto/deploy/systemd/infraops-mikrotik-backup.service \
  /etc/systemd/system/infraops-mikrotik-backup.service
install -m 0644 /opt/infraops-auto/deploy/systemd/infraops-mikrotik-backup.timer \
  /etc/systemd/system/infraops-mikrotik-backup.timer
chmod 0755 /opt/infraops-auto/scripts/run_mikrotik_daily_backup.sh
systemctl daemon-reload
systemctl cat infraops-backup-v27.service   # confirm ExecStart is the wrapper, not import app
```

One-shot test (does not enable the timer):

```bash
systemctl start infraops-backup-v27.service
systemctl status infraops-backup-v27.service
# or the new name:
systemctl start infraops-mikrotik-backup.service
```

If both the legacy timer and the new timer would fire the same work, enable only one:

```bash
systemctl enable --now infraops-mikrotik-backup.timer
systemctl disable --now infraops-backup-v27.timer   # if it exists
```

Installer (dry-run first):

```bash
python3 -B /opt/infraops-auto/scripts/install_mikrotik_backup_unit.py
python3 -B /opt/infraops-auto/scripts/install_mikrotik_backup_unit.py --apply
```

## Frozen image, systemd-only (no new image)

Exact `sha256:f98a2ed9…` has **no** backup CLI. Host must have this script, then:

```bash
# Inside the running agent (UID 10001), stdin = host script — never import app
docker exec -i infraops-ai-agent-1 /usr/bin/python -B - \
  --backup-root /data/daily-backups --database /data/history.db \
  < /opt/infraops-auto/scripts/mikrotik_daily_backup.py
```

Equivalent unit ExecStart: `/bin/bash /opt/infraops-auto/scripts/run_mikrotik_daily_backup.sh`

Do **not** set `INFRAOPS_AGENT_HTTP_PORT` as a workaround: import still calls
`serve_forever()` and the backup never runs.
