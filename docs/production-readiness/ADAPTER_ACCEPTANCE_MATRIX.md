# Write-adapter acceptance matrix

| Adapter | Discovery | Auth | Health | Read | Recovery implemented | Recovery accepted | Production write enabled | Notes |
|---------|-----------|------|--------|------|----------------------|-------------------|--------------------------|-------|
| MikroTik | Partial | Enrollment | Partial | Yes | Lab candidates | NO | NO | PoE/port physical apply blocked |
| Technitium/DNS | Yes | Lab | Yes | Yes | Service start + release | Lab only | NO | XXIX durable peer lock; no zone wipe; no caller admission |
| Ubuntu/systemd | Yes | Host-local | Contract | Yes | Start / approved restart | NO | NO | `ubuntu_host_adapter` contracts |
| Docker | Yes | Host-helper | Yes | Yes | Container start | NO | NO | Fenced helper only |
| Grafana/Prometheus | Yes | Local | Watchdog | Yes | Observe / start enrolled | NO | NO | Independent watchdog |
| QNAP/Plex | Partial | Session TBD | Partial | Yes | Enrolled maintenance | NO | NO | No destructive storage ops |
| Cloudflare | Partial | Docker | Partial | Yes | Tunnel start | NO | NO | Existing auto path gated |
| Zyxel | Partial | Live discovery TBD | Partial | Partial | Topology-bound only | NO | NO | NWA210AX v2 |
| Starlink/Teltonika | Partial | Independent WAN | Partial | Yes | Never last-path sacrifice | NO | NO | Phase XXX `wan_health` collector + inventory/enrollment/lock admission |
| Fibaro | Partial | Real auth TBD | Partial | Yes | Restricted hazardous devices | NO | NO | Locks/security blocked |
| Malachov | Yes | HMAC observe | Yes | Yes | Observation only | NO | NO | Remote writes NO-GO |

Legend: green production-ready must never be inferred from connection tests alone.
