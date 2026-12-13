# Isolated InfraOps staging

Functional staging stack for PR #3 Phase III. Does **not** contact production inventory or mount the production Docker socket.

## Start

```bash
docker compose -f staging/docker-compose.yml up --build -d
```

Agent health: `http://127.0.0.1:8090/health`  
Ready: `http://127.0.0.1:8090/ready`

## Acceptance

```bash
docker compose -f staging/docker-compose.yml --profile acceptance run --rm acceptance
# or locally:
INFRAOPS_STAGING=1 python staging/acceptance_smoke.py
INFRAOPS_STAGING=1 python staging/acceptance_scenarios.py
```

### AUD-R4-08 — production-equivalent (Chainguard) acceptance

Debian `Dockerfile.agent` stays the compose/recovery image. Mandatory acceptance
against the exact managed production candidate (digest bind / tip rebind) is a
**separate** gate — no NUC/prod deploy:

```bash
INFRAOPS_REQUIRE_AUD_R4_08_CI=1 python3 -B scripts/aud_r4_08_prod_staging_accept.py \
  --evidence-dir security-evidence --allow-tip-rebind
```

## Tear down (staging only)

```bash
docker compose -f staging/docker-compose.yml down -v
```

## Services

- Real staging agent (`staging/agent_entrypoint.py`)
- Isolated executor
- CoreDNS dns1/dns2 with canary zone (UDP/TCP)
- Mock Jira + MikroTik (WireMock)
- App + recovery targets
- Prometheus + Grafana provisioning
- Textfile/node exporter
- Verify probe helper

Administrative ports bind to `127.0.0.1` on the host. Rotate `staging/secrets/grafana_admin_password.txt` for any shared environment; do not reuse production credentials.
