# Runtime integration matrix (BUG-XXXVII-012)

Honest capability status — a catalog entry or interface is **not** proof of a working integration.

Legend:

| Status | Meaning |
|--------|---------|
| implemented | Code exists in-repo |
| connected | Invoked from continuous worker / runtime path |
| tested | Hermetic automated tests cover the path |
| independently verified | Independent probe/evidence gate exists |
| physically accepted | Live device acceptance completed |
| unsupported | Explicitly out of scope / NO-GO under freeze |

| Surface | implemented | connected | tested | independently verified | physically accepted | Notes |
|---------|:-----------:|:---------:|:------:|:----------------------:|:-------------------:|-------|
| Technitium autonomous recovery | yes | yes | yes | yes (DNS UDP/TCP) | no | Mode-1; `PRODUCTION_*` empty |
| Authoritative DNS reservation | yes | yes | yes | n/a (ledger) | n/a | IMMEDIATE + flock |
| Execution claim / finalize | yes | yes | yes | n/a (ledger) | n/a | IMMEDIATE + flock + CAS |
| Software rollback contracts | yes | yes | yes | yes (evidence gate) | no | Planning module split; adapters empty |
| Multi-step software plans | yes | optional | yes | evidence gate | no | `PRODUCTION_MULTI_STEP_PLANS` empty |
| Enrollment lifecycle | yes | scripts | yes | checklist | no | No auto production fill |
| Platform fences | yes | claim path | yes | n/a | n/a | History materialization |
| Readiness `/ready` | yes | HTTP | yes | n/a | n/a | Never authorizes mutation |
| MikroTik collectors | yes | yes | partial | partial | no | PoE/port writes NO-GO |
| Starlink | thin | monitor only | partial | no | no | No dish API module |
| Teltonika | yes | monitor | partial | partial | no | Helper/candidate |
| Zyxel | yes | collect | partial | weak | no | Write NO-GO |
| QNAP / Plex | yes | collect | partial | partial | no | Live NAS acceptance required |
| Fibaro | yes | diagnose | partial | blocked | no | Restart helper safety-blocked |
| Grafana / Prometheus | collect | yes | partial | probe | no | No dedicated adapter package |
| Cloudflare tunnel | observe | yes | partial | public probe | no | Container start only |
| Jira sync | yes | worker | hermetic | n/a | no | Probe/hermetic only |
| AI recommendations | seams | optional | yes | n/a | no | Synthetic ≠ production |
| Deployment auto_deploy | yes | scripts | yes | checklist | no | Software-install only |
| Incident memory / retrieval | yes | yes | yes | n/a | n/a | Durable SQLite |
| Forward recovery sequences | yes | runtime tick | yes | observe gates | no | Crash-window resume covered |
| Production freeze / SafetyState | yes | bootstrap | yes | env evidence | n/a | GitHub merge = UNKNOWN |

Updated: 2026-12-12 Europe/Bratislava. Freeze: no physical acceptance claims.
