# Isolated integration lab

Reproducible Docker Compose stack for functional verification without physical
production infrastructure. Results are **isolated-lab** evidence only.

`production_go=false`. Lab `LAB_PASS` is not production PASS.

## Start

```bash
docker compose -f lab/docker-compose.yml up -d
python3 -B lab/runner.py --evidence lab-evidence.json
docker compose -f lab/docker-compose.yml down -v
```

The runner fails closed if Docker or Compose cannot start. It does not claim
the lab ran when the stack is unavailable.

Packet loss uses a userspace loss proxy. Kernel `sch_netem` is attempted and
recorded, but the scenario does not depend on that module being present.

## Recovery rule

A remediator command exiting 0 is never successful recovery. Recovery requires
an independent observation (`http_observe`, `dns_query`, `prometheus_query`,
or another observer source listed in `lab/honesty.py`).

## JARVIS self-healing integration

```bash
docker compose -f lab/docker-compose.yml up -d
python3 -B lab/self_healing_runner.py --evidence self-healing-lab-evidence.json
docker compose -f lab/docker-compose.yml down -v
```

The lab runner injects failures and independently observes outcomes. JARVIS
performs detection, RCA, policy, sandbox remediation, verification, rollback,
and incident memory. `INTEGRATION_PASS` is not release PASS. Infrastructure
`LAB_PASS` stays a separate result. `production_go=false`.

Monitoring recovery requires a post-recovery scrape of `lab_up`, not only
Prometheus `/-/ready`. Packet-loss detection requires the intended 50% loss
band. Latency recovery must return near the pre-fault baseline.

## Out of scope

- Production, NUC, Exact, auth bind, executor
- Physical device writes
- Relabeling lab results as production acceptance
- Existing staging stack under `staging/` (unchanged)
