# InfraOps staging environment

Reproducible isolated stack for software acceptance. It must not point at production DNS1/DNS2, CCR2004, CRS devices, or live WAN controllers.

## Start

```bash
docker compose -f staging/docker-compose.yml up
```

Optional profiles:

```bash
docker compose -f staging/docker-compose.yml --profile dns --profile agent up --build
```

## Included

- Prometheus
- Grafana
- WireMock Jira endpoint
- Optional Technitium DNS mocks (`dns` profile)
- Optional agent image scaffold (`agent` profile)

## Acceptance posture

- Emergency Stop remains fail-closed.
- Production write adapters stay disabled.
- Physical MikroTik/QNAP/Fibaro/Malachov writes require separate authorization outside this stack.
