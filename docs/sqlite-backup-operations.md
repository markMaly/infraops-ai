# SQLite backup and recovery

Install the two Python scripts together into a trusted root-owned directory and adjust the example systemd service ExecStart to match that directory. Configure the actual host-visible database mount and existing node_exporter textfile collector path. Never guess the Docker volume path. Create a private backup directory or use systemd StateDirectory. Enable the timer only after a manual successful test.

The default retention is 14 verified snapshots. Retention runs only after a new successful snapshot and verification of the retained set. Keep a separate off-host copy and independently retain the SHA-256 digest; a local manifest is not independent protection against tampering. Use a separate folder and metric file for each database.

## Prometheus / Grafana
Collect the generated textfile through node_exporter. Alert on:
- infraops_sqlite_backup_success == 0
- time() - infraops_sqlite_backup_last_success_timestamp_seconds > 93600
- absent(infraops_sqlite_backup_success)
- infraops_sqlite_backup_disk_free_bytes < 1073741824

Track database size and backup duration as graphs. The metrics file must be in a trusted directory writable by the backup job; do not make the private backup directory world-readable.

## Recovery
Verify the snapshot with sqlite_backup.py BACKUP --verify-sha256 DIGEST, then stage a new file using sqlite_backup.py BACKUP NEW_FILE --stage-recovery-sha256 DIGEST. Never replace an active database. Stop and independently verify quiescence of all database writers and repair workers; preserve the current database, WAL and SHM together for forensic review. Compare executor audit, outstanding dispatches, Jira delivery and reservation records against the recovery point. Quarantine uncertain operations and obtain operator approval before any cutover. Do not start automatic repair until reconciliation is complete. There is intentionally no automatic live database replacement.

The timer is opt-in. The local backup does not protect against loss of the host or disk. Do not prune incident/audit records automatically.

### Prepared recovery safety gate
Use `sqlite_recovery_prepare.py` to stage a recovery candidate with a persistent offline recovery manifest. While review is pending, the runtime forces safe mode and Emergency Stop, refuses API requests that would enable recovery, and suppresses Jira writes. Historical pending Jira deliveries are marked uncertain, not replayed. Reconcile all executor and external delivery ledgers offline before an authorized operator clears the manifest review flag; there is deliberately no UI bypass. Keep the original databases and audit evidence. A review flag is not a substitute for independently verified quiescence.
