# GP1.4.2.8 — Technitium DNS adapter acceptance

2026-12-08. PR #3. Reviewed implementation through b5831377b32128d62440bc7b04cfe4d8e66405b4; test syntax fix 328f6343a81f38d4e2aa9ef74bc6c262a3984ad1.

Decision: NO-GO for production DNS recovery, automated synchronization and merge to auto-deployed main.

## CI evidence
- Resolver run 48011536149 at 26dcfd8: 1873 tests, one import error and one skipped; sandbox integration passed. Security passed.
- Root cause: unterminated string in tests/test_dns_peer_protection.py line 79; corrected in 328f634.
- Final CI must be green on exact final candidate; not yet confirmed.

## Acceptance gates
| Gate | State | Missing acceptance evidence |
|---|---|---|
| DNS monitoring | PARTIAL | Live direct UDP/TCP observations, authenticated service health |
| Independent verification | PARTIAL | Approved external canary, authenticated independent probes |
| Peer protection | PARTIAL | Host-local fencing and cross-executor coordination |
| Automatic recovery | PARTIAL | Trusted start-only transport; final peer observation and ownership enforcement at host |
| DoH / DoT | PARTIAL | Live TLS validation, independent probes, certificate expiry monitoring |
| Configuration synchronization | PARTIAL | Approved per-peer baseline and complete authenticated zone exports; no automatic writes |
| Reconciliation | PARTIAL | Authorized `release-dns` + durable `dns_operator_release` implemented; orphaned/ambiguous history remains globally quarantined until consistent evidence exists; live operator drill still required |
| Production acceptance | BLOCKED | Full live evidence, final CI and explicit operator approval |

## Lab acceptance matrix
Production references: dns1 192.168.7.36, dns2 192.168.7.23. Do not induce faults on either live DNS server. Use isolated replicas with dedicated canaries and a separate trusted management path.
- Verify direct internal and external DNS queries over UDP, TCP, DoH and DoT; wrong answers, invalid TLS, timeout and stale evidence must not authorize recovery.
- Simulate one stopped service and healthy peer; only start-only recovery can be considered. Simulate peer loss before dispatch and verify zero start calls.
- Simulate ambiguous transport response, crash after durable marker, lost reservation, orphaned fence and incomplete database restoration. Preserve all history and block replay.
- Verify three or more independent recovery cycles and stable canary contracts; configuration drift and any failed peer must prevent verified recovery.
- Validate per-peer configuration digests, complete zone inventory, SOA serials, CNAME conflicts and legitimate differences. No automatic synchronization or deletes.
- Test emergency stop and independent host-side fencing before enabling any production transport.

## Limitations
The recovery candidate is isolated and injected callbacks are lab-only. Current quarantine deliberately treats any retained DNS execution evidence as unresolved, even verified_reserved, until an authorized release mechanism exists. This can block unrelated recovery operations. No live access, host changes, production enrollment or physical acceptance performed. Proceed to GP1.4.3 only as isolated development.
