# HTTP integration acceptance
Grafana events currently enter the resolver through normalized JSON files in /data/incidents-inbox, not the application admin POST handler. Verify the separately deployed receiver/contact point and shared volume on the actual NUC. Do not send Grafana an administrator token or expose a new unauthenticated write endpoint. The generated handler loopback regression exercises unauthorized and malformed browser POST requests; it does not validate live Grafana delivery, Cloudflare routing, browser rendering or real credentials. Production acceptance still requires these tests.

## Preserved ingress (do not replace)

| Piece | Value |
|-------|--------|
| Inbox env | `INFRAOPS_INCIDENTS_INBOX` |
| Inbox default | `/data/incidents-inbox` |
| Normalize | `resolver.grafana_incident_hooks.normalize_alertmanager_webhook` |
| Persist batch | `write_inbox_batch` → JSON file only |
| Execute | existing `resolver_ingest` → `incident_worker` |
| In-runtime webhook | `POST /grafana-webhook` (alias `/grafana-alertmanager-webhook`) **before** CSRF/admin gate |
| Auth | `Authorization: Bearer <INFRAOPS_GRAFANA_WEBHOOK_TOKEN>` (≥32, ≠ admin) + optional HMAC headers |
| Host gate | `valid()` loopback Host **or** `JARVIS_WEBHOOK_TRUSTED_HOSTS` (SEC-16 F-02) |
| Handler | `authorize_grafana_webhook_request` → `accept_grafana_webhook` → inbox batch |
| Forbidden credentials | JARVIS session cookie; `INFRAOPS_INTEGRATION_ADMIN_TOKEN` as Grafana contact-point secret |
| Access JWT | Webhooks **bypass** Cloudflare Access; interactive/public routes validate when `JARVIS_CF_ACCESS_*` set |
| External `infraops-webhook` | Preserved optional contact-point; must still land JSON in the same inbox |
| Edge manual | `docs/jarvis-next-generation/CLOUDFLARE_ZERO_TRUST_MANUAL.md` (no live CF from agents) |

## Hermetic autonomous E2E (no NUC)

- Generated V2.38: `POST /grafana-webhook` with webhook Bearer
- Or fixture: `tests.helpers.grafana_webhook_receiver.start_hermetic_webhook_receiver`
- Assert: HTTP 202 → durable inbox JSON → then drive AutoResolver lifecycle

Ingestion alone ≠ recovery proof. Lifecycle acceptance stays owned by the Grafana webhook E2E worker (`docs/grafana-webhook-e2e-acceptance.md`).
