# Offline restore rehearsal

Use an isolated host, a verified deployment backup, and the SHA-256 of deployment.json retained independently at backup time. Run:

    python3 scripts/restore_rehearsal.py /private/backup /private/new-report --manifest-sha256 <independently-retained-hash> --agent-database database-0.sqlite

Select the actual agent database explicitly; the example index is not a discovery result. The tool verifies source and ledger hashes, stages each database privately, invokes the existing emergency-stop recovery preparation for the agent database, and removes temporary copies. Only a report is retained. It never restores production files or starts services. Obtain an independent manifest digest before relying on this procedure. Physical device fencing, operations since backup, remote helper ledgers, secrets, and real service startup require separate reconciliation. CI fixture tests and this tool do not establish disaster recovery readiness on the NUC.
