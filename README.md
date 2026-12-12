# InfraOps AI

InfraOps source snapshots, upgrade scripts and Grafana dashboard.

- `source/` contains the available application and executor snapshots. These are historical inputs, not an export of the live NUC.
- `upgrades/` contains staging scripts. Use the installed sources for the matching prerequisite version. RouterOS extensions through V2.26 are staged and have not been validated on live hardware.
- `dashboards/` contains the Infra NOC Grafana dashboard.

## RouterOS V2.26: generic reads and writes

V2.26 removes the fixed menu/operation limit through two additional tools. Existing
typed changes and diagnostics remain available and retain their original policies.

- `routeros_read`: print any RouterOS menu using an absolute slash-separated path,
  such as `/ip/firewall/filter`, `/interface/wifi` or `/routing/bgp/session`.
  Modes: `detail`, `terse`, `stats`, `count-only`. Unsupported menus/modes fail on
  the device. Only `count-only` returns a numeric value to the model; detailed
  stdout/stderr are retained as private local files because they can contain secrets.
  Use the existing diagnostic tools when model-readable evidence is needed.
- `propose_routeros_command`: propose any noninteractive RouterOS CLI command or
  script, including reads, `add`, `set`, `remove`, `enable`, `disable`, `move`,
  resets, imports/exports, backups/restores, scripts, reboot and package operations.
  Availability depends on RouterOS version, installed packages and the enrolled SSH
  account's permissions. This is not a promise that every command exists on every device.

### Stage the upgrade

Use the **installed V2.25** application and executor sources, not the historical
`source/` snapshots: `py upgrades/upgrade-infraops-v226.py <installed-app.py> <installed-executor.py> <new-output-directory>`
(use `python3` instead of `py` on Linux). The script validates expected source
anchors, compiles both outputs and creates private `app.py` and `executor.py` files.
It does not deploy files, restart services, modify enrollment or contact devices.
An existing output directory is never overwritten. Review and deploy both files
using the existing service/container procedure. A prerequisite upgrade can be
staged with the matching V2.22, V2.23 and V2.25 scripts.

### Explicit enrollment and approval

In the executor-owned, private `/opt/infraops-executor/devices-v222.json` registry,
use an existing RouterOS device alias with `type` set to `routeros`, its configured
`ssh_alias` and the exact `expected_identity`:

- Set `allow_routeros_read` to boolean `true` to enable generic menu reads.
- Add `routeros_command` to its `allow_changes` array to enable arbitrary command
  proposals. Preserve any existing typed operation entries. This grants a broad
  capability to the executor; enable it only for explicitly authorized devices.
- Keep SSH host keys pinned in the existing executor SSH configuration and grant
  only the device permissions needed. Discovery does not enroll a device.

Proposals never execute immediately or through automatic chat/incident policy.
In **Operations**, expand **Podrobnosti**, review the entire `request.command` and
the target device, then approve or reject. The executor rechecks identity and
enrollment; proposals expire after ten minutes and cannot be replayed after an
execution attempt. Incident analysis cannot invoke the proposal tool.

### Results and limitations

Full stdout/stderr are written to unique mode-0600 files under the executor's
private `/opt/infraops-executor/routeros-output/` directory. RPC results contain
paths, byte counts, exit status and timeout information, not file contents.
Inspect these files locally; do not paste secret-bearing output into chat. Apply
an operator-managed retention policy and monitor disk usage for large outputs.
Commands themselves are retained in proposals/audit, so never embed credentials
or other secrets in a proposed command.

Arbitrary commands have **no automatic rollback or state verification**. After an
attempt the proposal becomes `manual_review`, even with exit code zero; it must
not be reported as verified success. RouterOS errors may appear only in output.
Use separate diagnostics and operator review to verify the intended result.
SSH has a 60-second timeout and no interactive stdin/TTY. A timeout, reboot or
disconnect can leave the result unknown while the device continues working;
inspect the device before proposing another attempt. Commands requiring a
terminal or interactive confirmation are not supported. Destructive operations
can erase configuration or lose management access; arrange recovery access first.
After changing identity, update enrollment's `expected_identity` before further calls.

## Fibaro HC3 V2.27: generic REST reads and writes

V2.27 adds generic REST access alongside the existing `fibaro_devices` and
`propose_fibaro_switch` tools. It is staged only and has not been tested on live HC3 hardware.

- `hc3_read` performs GET against an exact operator-enrolled `/api/` target,
  including its query string. Examples: `/api/rooms`, `/api/sections`,
  `/api/devices?offset=0`, `/api/globalVariables`, `/api/scenes`, `/api/profiles`.
  Response bodies remain local; use `fibaro_devices` for model-readable device summaries.
- `propose_hc3_request` supports GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE on
  any `/api/` endpoint the HC3 firmware and account permit. This covers device
  actions, scene execution and editing, rooms, sections, variables, profiles,
  Quick Apps and other supported resources without a fixed endpoint list.
  Endpoint availability and exact request schemas must be checked against the controller's API.
  Unrestricted requests **always require manual approval**, even GET: some endpoints
  can have side effects despite their HTTP method.

### Stage and enroll HC3

Run `py upgrades/upgrade-infraops-v227.py <installed-v226-app.py> <installed-v226-executor.py> <new-output-directory>`
(use `python3` on Linux). Review and deploy both staged files using the existing
deployment procedure. Staging does not contact the controller or change live services.
The V2.26 RouterOS extension remains intact.

Use the executor's existing private `devices-v222.json` registry. For an explicitly
authorized HC3 alias, retain `type: fibaro`, its HTTPS-origin `url` and its
`credentials` file name:

- Set `allow_hc3_read` to boolean `true` and set `hc3_read_targets` to a list of
  **exact** safe API targets, such as `["/api/rooms", "/api/devices?offset=0"]`.
  This is not a prefix or wildcard list; a different query needs its own entry.
  Enroll only GET URLs the operator has verified are safe. Other reads can use a
  manually approved REST proposal instead.
- Add `hc3_request` to the `allow_changes` array to enable unrestricted proposals.
  Existing `switch_ids` authorization and typed switch behavior are unchanged.
- The executor-owned mode-0600 credential JSON contains `username` and `password`.
  An optional private `headers` object supports firmware-specific headers, e.g.
  `X-Fibaro-Version` or a required PIN header. Never put passwords/PINs in chat,
  proposal bodies or URLs. Authentication and routing headers cannot be overridden.
- HTTPS certificate verification stays enabled. Install the required CA in the
  executor's trust store; do not disable verification. HTTP, redirects, URL userinfo,
  path traversal and environment proxies are rejected or disabled.

### Request bodies, approval and results

Provide `device`, `method`, `path`, `body`, `encoding` and `content_type` for every
proposal. Use `encoding: none` with empty `body` and `content_type` for no body;
otherwise select `json`, `text` or `base64` and provide an explicit content type.
Base64 permits binary payloads, including prebuilt multipart content with its
matching boundary. Serialized requests are limited to 24,576 bytes; large file
uploads/restores require a separate operator workflow.

In **Operations**, expand **Podrobnosti** and review the controller, HTTP method,
entire path/query and body before approval. Proposals expire after ten minutes;
enrollment and credential-file fingerprints are rechecked before sending. Automatic
chat/incident policy cannot approve them, and execution attempts cannot be replayed.

Response bodies, including HTTP error responses, are stored in unique mode-0600
files in `/opt/infraops-executor/hc3-output/`, capped at 2,000,000 bytes with an
explicit truncation flag. RPC results contain only local file metadata, HTTP
status and transport/truncation flags, not response bodies or authentication headers.
Apply local retention and inspect secret-bearing responses only on the executor.
Requests have a 15-second network timeout; failures are not automatically retried.
After any attempt the proposal enters `manual_review`: HTTP 2xx is not proof of
physical device state, scene completion or a verified configuration change.
There is no generic rollback; verify independently before retrying uncertain requests.

## QNAP and Raspberry Pi V2.28

V2.28 adds QNAP access over **SSH and HTTPS API**, and generic Raspberry Pi SSH
read/write access. RouterOS, HC3 and existing typed host-service operations remain
available. This is a staged extension, not a live-device deployment or validation.

### Stage the upgrade

Run `py upgrades/upgrade-infraops-v228.py <installed-v227-app.py> <installed-v227-executor.py> <new-output-directory>`
(use `python3` on Linux), then review and deploy both staged files through the
existing deployment procedure. Existing output directories are never overwritten.
Staging does not contact devices, create SSH keys, renew API sessions or change enrollment.

### SSH: QNAP and Raspberry Pi

In the private executor-owned `devices-v222.json` registry:

- Use `type: qnap` for a NAS. For a Raspberry Pi, keep the existing `type: ssh`
  to retain `ssh_host_status` and typed service management. Explicit
  `type: raspberry_pi` is also accepted by the new generic SSH tools.
- Set `ssh_alias` to an operator-configured host alias in
  `/opt/infraops-executor/ssh-v222.conf`. Configure the real host, user and private
  key there, pin its host key in the configured known-hosts file, and verify it
  independently. No arbitrary hostname or user is accepted from a tool request.
- Set `allow_ssh_read` to boolean `true` and configure `ssh_read_commands` as a
  name-to-exact-command object, e.g. `{"uptime":"uptime","disk":"df -h"}`.
  Only enroll commands verified safe on that host. `ssh_read(device, operation)`
  runs the named command without interpolating user text or adding arguments.
- Add `ssh_command` to `allow_changes` to enable `propose_ssh_command(device, command)`.
  This supports any noninteractive command or script allowed by the SSH account,
  including service management, file changes and maintenance. Every unrestricted
  command, including an unenrolled read, requires manual Operations approval.

SSH has no stdin or TTY, a 60-second timeout and a 16,384-byte UTF-8 command limit.
Grant only necessary device permissions; sudo is not enabled or elevated by this
upgrade. Where authorized, commands should use noninteractive sudo (`sudo -n`).
Long-running/interactive jobs require a separate operator workflow. Killing a
timed-out local SSH process does not guarantee the remote command stopped.
stdout/stderr are drained concurrently and each local capture is capped at
2,000,000 bytes, with a truncation flag, under the private `ssh-output/` directory.

### QNAP HTTPS API

For a `type: qnap` device, configure its HTTPS-origin `url` (no path, query,
userinfo or fragment) and private `credentials` JSON file name. SSH and API can
share the same registry entry, but their permissions are independent:

- Set `allow_qnap_read` to boolean `true` and `qnap_read_targets` to a list of
  exact operator-verified safe GET targets, including their public query string.
  `qnap_read(device, path)` runs only those targets. QNAP GET endpoints can perform
  writes, so neither a GET method nor a path prefix proves safety.
- Add `qnap_request` to `allow_changes` for `propose_qnap_request`. It accepts
  GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE against origin-relative paths,
  including firmware/application-specific `/cgi-bin/` and `/api/` endpoints.
  Every unrestricted request requires manual approval, including GET.
- The executor-owned mode-0600 credential JSON contains `headers` and/or `query`
  objects for the authentication mechanism required by the actual QNAP API.
  For example, an operator-managed SID can be supplied as private `query.sid`,
  or a firmware-supported session cookie/token as a private header. Use the
  mechanism documented for the installed firmware/application; no universal
  QNAP login endpoint or automatic SID renewal is assumed. MFA/session renewal
  remains operator-managed. Private query keys cannot be overridden by proposals.
- Never put passwords, SID values, cookies or tokens in chat, proposal URLs or
  bodies. Routing/proxy headers are forbidden. HTTPS certificate verification
  stays enabled; install the appropriate CA in the executor trust store rather
  than disabling verification. Redirects and environment proxies are disabled.

API proposals use the HC3 tool's body contract: `none` with empty body/content type,
or `json`, `text`, `base64` with an explicit `content_type`. Form-encoded QNAP
requests can use `text` with `application/x-www-form-urlencoded`. Serialized
requests are capped at 24,576 bytes; large uploads/restores need another workflow.
Responses are captured privately under `qnap-output/`, capped at 2,000,000 bytes,
with a 15-second network timeout. Metadata is returned to the model, not bodies
or injected authentication. HTTP 200 may still contain an expired-session or
application error; it never establishes a verified successful change.

### Manual approval and verification

In **Operations**, expand **Podrobnosti** and review the exact device and command,
or method/path/body. Proposals expire after ten minutes, enrollment is rechecked,
and QNAP credential changes invalidate API approval. Automatic chat/incident policy
cannot approve these operations, and attempted writes cannot be replayed.
After any attempt, `manual_review` means **unverified**, including exit zero or
HTTP 2xx. There is no generic rollback or automatic retry; independently verify
the result and arrange recovery access before destructive operations. Retain or
remove private output files locally according to an operator-managed policy.

## Technitium DNS Server V2.29: generic HTTP API

V2.29 adds generic Technitium API reads/writes alongside the existing
`technitium_read`, `technitium_records`, `technitium_probe` and `propose_dns_edit`
tools. Existing typed DNS1 Primary writes and DNS2 Secondary verification are
unchanged. This extension is staged only and has not been validated on live DNS servers.

- `technitium_api_read(device, path)` runs GET against an exact enrolled safe
  `/api/` target, including its query string. Examples include `/api/zones/list`
  and `/api/dashboard/stats/get?type=LastHour`. Enroll only verified read endpoints:
  Technitium also uses GET for operations that change configuration.
- `propose_technitium_request` supports GET, HEAD, OPTIONS, POST, PUT, PATCH and
  DELETE on any `/api/` endpoint permitted by the installed version and API token.
  This supports zones and record types beyond the typed tool, settings, cache,
  allow/block lists, statistics, logs and other exposed API functions without a
  fixed endpoint list. Every unrestricted request requires **manual approval**,
  including GET. Check the installed server's API schema before proposing a request.

### Stage and enroll Technitium

Run `py upgrades/upgrade-infraops-v229.py <installed-v228-app.py> <installed-v228-executor.py> <new-output-directory>`
(use `python3` on Linux), then review and deploy both staged files through the
existing procedure. Staging neither contacts DNS servers nor changes live configuration.

Create an explicitly authorized server alias in the executor's private
`devices-v222.json` registry with:

- `type: technitium`, the server's HTTPS-origin `url` and a private `credentials`
  JSON file name. Use the actual management hostname and port, e.g. the existing
  deployment uses HTTPS port 53443. No URL path, userinfo, query or fragment is allowed.
- `allow_technitium_read: true` and a `technitium_read_targets` list of exact safe
  targets, e.g. `["/api/zones/list", "/api/dashboard/stats/get?type=LastHour"]`.
  A different query is a different target; no wildcard/prefix authorization applies.
- Add `technitium_request` to `allow_changes` to enable unrestricted API proposals.
  Read and write permissions are independent; tokens must also have the required
  server-side permissions. Use least-privilege tokens for the intended server/scope.

The executor-owned mode-0600 credential file under `/opt/infraops-executor/`
contains `{"token":"<operator-provisioned-api-token>"}`. The token is injected as
`Authorization: Bearer ...`, matching the existing integration, never into public
request URLs. Existing application `/data/dns-secrets/` files are not automatically
copied or enrolled. Do not put tokens/passwords in chat, proposal parameters or
bodies; authentication/password fields in query strings and JSON/form parameters
are rejected. Token provisioning/renewal and credentials-changing API operations
belong in an operator-managed secret workflow.

HTTPS certificate verification remains enabled; install the appropriate CA in the
executor trust store. Plain HTTP, redirects, environment proxies, origin escape
and path traversal are not supported. API bodies use `none` with empty body and
content type, or `json`, `text`, `base64` with an explicit content type. Use `text`
and `application/x-www-form-urlencoded` for form APIs. Requests are capped at
24,576 serialized bytes; large backup uploads/restores require another workflow.

### DNS approval, responses and verification

Review the exact server, endpoint, query/body, zone role and replication/availability
effects in **Operations / Podrobnosti**. Proposals expire after ten minutes;
enrollment/token changes block execution. Automatic chat/incident policy cannot
approve requests, and attempted writes cannot be replayed or automatically retried.

Generic requests target **one server only**. They do not automatically select a
Primary, protect the typed tool's hostname list, mirror changes, verify a Secondary
or roll back. Prefer `propose_dns_edit` for supported A/AAAA/CNAME changes when its
DNS1-write/DNS2-verification workflow applies. Generic enrollment is a separate,
broader permission that must be reviewed deliberately.

Response bodies remain in private mode-0600 files under `technitium-output/`, capped
at 2,000,000 bytes, with a 15-second network timeout. RPC results contain transport
metadata and a small allowlisted `api_status`/`api_ok` summary, never raw DNS settings,
query history, tokens or server error messages. Unknown, binary and truncated
responses have no positive API-status assertion. Inspect sensitive output locally
and apply an operator-managed retention policy.

HTTP 200 can contain `status: error` or `invalid-token`. Even HTTP 2xx with API
`status: ok` is not proof of correct records, DNS health, completed propagation or
replication. Attempted proposals end in `manual_review` with `verified: false`;
verify intended state and affected resolvers independently before another attempt.

## Ubuntu Linux V2.30: SSH and local read/write commands

V2.30 adds `ubuntu_read(device, operation)` and
`propose_ubuntu_command(device, command)` for both enrolled Ubuntu SSH servers and
the local executor runtime. Arbitrary noninteractive commands/scripts cover
diagnostics, package management, services, files, users/groups, permissions,
networking, storage and maintenance within the selected account's permissions.
This is generic command execution, not a fixed list of Linux operations or a sandbox.

### Stage and enroll Ubuntu

Run `py upgrades/upgrade-infraops-v230.py <installed-v229-app.py> <installed-v229-executor.py> <new-output-directory>`
(use `python3` on Linux), then review and deploy both staged files through the
existing procedure. Staging neither runs Ubuntu commands nor changes live services.

In the private executor-owned `devices-v222.json` registry, create an explicitly
authorized alias with `type: ubuntu` and an explicit `transport: ssh` or
`transport: local`. No transport is selected automatically.

- Set `allow_ubuntu_read` to boolean `true` and `ubuntu_read_commands` to a map
  of safe operation names to exact commands, e.g.
  `{"uptime":"uptime","disk":"df -h","services":"systemctl --failed --no-pager"}`.
  `ubuntu_read` accepts only the operation name; it never interpolates user text.
  Only enroll commands verified read-only in that particular runtime.
- Add `ubuntu_command` to `allow_changes` to permit arbitrary command proposals.
  Every unrestricted command requires **manual Operations approval**, including
  read commands not present in the map. Read and write permissions are independent.
- For SSH, set `ssh_alias` to a configured host alias in
  `/opt/infraops-executor/ssh-v222.conf`, with the intended user/key and independently
  verified pinned host key. Confirm the remote OS and installed commands separately;
  Ubuntu enrollment is not a live OS discovery result.
- Existing `type: ssh` entries retain their original generic SSH tools and service
  policies. They already permit Ubuntu access through `ssh_read` and
  `propose_ssh_command`; use a separate Ubuntu alias for the new tools rather than
  silently reclassifying an existing host.

### Explicit local execution

Local aliases additionally require `allow_local_execution: true` and
`expected_machine_id_sha256`: the SHA-256 digest of the **stripped, lowercase
contents of `/etc/machine-id`, without a trailing newline**. Obtain the digest in
the actual executor runtime and review it independently. Do not copy a digest
from an unrelated workstation or assume a container has its host's identity.
Local calls require Linux, `/etc/os-release` with `ID=ubuntu`, and a valid matching
machine ID. Local machine identity and effective user ID are rechecked on approval.

**Local means the executor's actual namespace/container**, not automatically the
physical Ubuntu NUC. A Debian/Alpine executor container is not a local Ubuntu
runtime; use an enrolled SSH target for the Ubuntu host instead. A machine-ID
hash is an enrollment check, not hardware attestation or a containment boundary.

Local Bash is launched as `/bin/bash --noprofile --norc -c` with working directory
`/`, a minimal PATH/HOME/locale environment, no interactive stdin/TTY and a separate
process group. It runs with the executor's existing privileges. No sudo access is
granted automatically; authorized noninteractive privilege elevation must already
exist, e.g. narrowly scoped `sudo -n`. Review the effective user shown in the
proposal's `before.euid`, especially when the executor runs as root.

**Arbitrary local commands can modify the executor itself**, including installed
code, credentials, enrollment, approval state and audit files. Manual approval is
not a sandbox. Enable this capability only for trusted operators and use external
audit/recovery controls and least privilege; those files are not protected from
an approved command running with sufficient privileges.

### Approval, output and limits

In **Operations / Podrobnosti**, review the exact alias, transport, command,
privileges, destructive effects and recovery access. Proposals expire after ten
minutes; changed enrollment, local identity or effective privileges block execution.
Automatic chat/incident policy cannot approve commands, and an attempted command
cannot be replayed. Never embed credentials or other secrets in commands because
the exact command is retained in the proposal/audit.

Commands are limited to 16,384 UTF-8 bytes and a 60-second timeout. stdout/stderr
are captured privately, each capped at 2,000,000 bytes with truncation/capture-error
flags. SSH uses `ssh-output/`; local commands use `ubuntu-local-output/`. Model
responses contain metadata and local file paths, not command output. Apply local
retention and inspect sensitive output only on the executor.

Local cleanup terminates the command process group and bounds output-drain waits;
detached daemons, privileged children or service-manager-started jobs may survive.
SSH timeout does not guarantee remote cancellation. Completed writes are never
undone by a timeout. Interactive sessions and long-running/background jobs need
a separate operator workflow. Attempts end in `manual_review` with
`verified: false`, even for exit zero. There is no generic rollback, automatic
retry or state verification; independently check results before another attempt.

## V2.31: personalized English workspace

`ui/index.html` is a self-contained, dependency-free frontend embedded by
`upgrades/upgrade-infraops-v231.py`. Stage it with
`python3 upgrades/upgrade-infraops-v231.py <installed-app.py> <installed-executor.py> <new-output-directory>`.
It accepts installed V2.30 or refreshes V2.31, leaves executor behavior unchanged,
and switches controlled assistant instructions to English. Existing records and
backend error messages are not translated. No database schema changes are made.

The dashboard offers browser-local display name/workspace label, pinned diagnostic
starters, comfortable/compact layouts, and system/light/dark themes. Use the top
search box (or `/`) to find pages and guided actions. Guided diagnostics **only
prepare a draft**: review it in Assistant and explicitly send it. Model read-only
instructions are not an authorization boundary; executor enrollment and approval
policies remain authoritative. Operations show the exact request and require an
explicit review checkbox and confirmation before approval. `manual_review` remains
unverified, not successful. Existing conversations, incident evidence, knowledge
notes/archive/restore, budget settings and execution-policy controls remain available.

Personal preferences contain no credentials or chat history. They stay in this
browser profile, are not a login/account, and are shared by people using that
profile. Reset them under **My settings** without deleting server data. If browser
storage is unavailable, the UI works with nonpersistent preferences. Application
reachability and usage estimates do not establish device health or provider billing.

## Manually confirmed Git deployment on the NUC

`scripts/deploy.py` compares an explicitly selected **committed Git revision** with
a private local deployment ledger and the installed source hashes. The manifest
in `deploy/manifest.json` defines the supported upgrade chain from V2.21 through
V2.31. Unsupported bases, local source drift and non-descendant revisions fail
closed. It never copies `source/` snapshots over live files and does not infer
installation paths, credentials, device enrollment or service topology.

1. On the existing Ubuntu NUC, generate a configuration template with
   `python3 scripts/deploy.py --example-config`. Save it outside Git as a private
   file owned by the deployment user (mode `0600`). Replace **every** `REPLACE`
   value with the actual installed application/executor paths, service working
   directory, and stop/start commands. Commands are argv arrays, not shell strings;
   use the real systemd or container lifecycle procedure. Stop the agent before
   the executor; start the executor before the agent. `health_url` must be a
   reachable loopback HTTP `/health` endpoint. Keep state/backups outside the repo.
2. Commit and review all intended changes. Optionally run `git fetch origin`
   separately, then preview with
   `python3 scripts/deploy.py --config /private/deploy.json --ref origin/main`.
   Default `--ref HEAD` uses the current local commit. Uncommitted files are not
   deployed. Preview prints the pinned commit, changed paths, missing upgrade
   stages and configured lifecycle commands; it does not execute candidate code,
   stop services or write a deployment ledger. First adoption has no previous
   Git baseline, so it lists tracked files and stages from the installed version.
3. After reviewing and trusting that exact commit, run the same command with
   `--apply` in an interactive Linux terminal. Type `DEPLOY` followed by the full
   printed commit hash when prompted. There is intentionally no unattended/yes
   option. The selected commit's tests and upgrade scripts execute with the
   deployment user's privileges, so do not approve untrusted Git code.

Apply serializes deployments with a local lock, materializes a pinned snapshot,
runs its Python test suite, stages the missing upgrades and compiles outputs
**before** stopping services. It then backs up both sources and the prior ledger,
atomically replaces files, starts services and requires the expected application
health version before recording the deployed commit and source hashes. Changes
limited to docs/tooling advance the ledger without a source restart. V2.31 UI
changes can refresh V2.31; other runtime changes require an explicit new upgrade
and manifest entry. Already-recorded unchanged commits are a no-op.

Use the Python version supported by the installed application and all staged
scripts (Python 3.9+ is needed for `str.removesuffix`). The process needs permission
to read/write installed sources, private state/backups, and run the configured
lifecycle commands. Existing parent directories must be trusted and inaccessible
to untrusted writers. Files must be regular files, not symlinks. Atomic replacement
may not work with single-file container bind mounts; use an appropriate directory
mount and verify the actual container loads the replaced files.

On install/start/health failure, the script attempts to restore **source files**
and the prior ledger, restart the original services and check the old health
version. Rollback failures are reported explicitly with the backup path. This is
not transactional rollback of databases, device changes, service configuration,
or side effects of candidate code. The health check covers application reachability
and version, not independent executor/device correctness; validate those separately.
Keep external backups and recovery access. After a crash, inspect sources, services,
backup and ledger before removing a stale `<state_path>.lock` directory. Resolve
source drift deliberately rather than editing ledger hashes to bypass the check.
No live deployment or hardware validation is performed by repository tests.

## V2.32: durable incident resolver

Stage from installed V2.31 with
`python3 upgrades/upgrade-infraops-v232.py <installed-app.py> <installed-executor.py> <new-output-directory>`.
The staged application embeds `resolver/runtime.py`; no additional runtime Python
module installation is required. V2.32 can refresh its embedded runtime/UI through
the Git deployer. Executor code, credentials and enrollment are unchanged. SQLite
adds resolver settings, cases, an append-only attempt journal and verified-history
tables; back up the database before installing. Source rollback does not remove
or undo these tables. Only one application instance may own the resolver worker.

### Lifecycle and execution

New normalized Grafana inbox notifications drive
**firing → diagnosing → planning → resolving → verifying → resolved**.
Failed verification returns to planning after the configured cooldown, until the
attempt or overall time limit is reached; then it escalates and stays open. Missing
evidence never proves recovery. Grafana recovered notifications are tracked
separately, stop further repairs, and are not themselves an independent health
check. Matching uses event aliases and fingerprint; repeated firing notifications
do not restart the analysis. A later firing after Grafana recovery starts another
episode. Notifications older than the last normalized `received` timestamp are
ignored. This timestamp is receiver ordering, not a guarantee of upstream event
ordering: the external webhook receiver is not included in this repository.

The current executable adapter is **Alloy start only**, for the existing
`InfraOps Alloy stopped` / `infraops_action=start_alloy` runbook. Other incidents
receive read-only diagnosis and repair planning, then escalate for an operator;
this is not a universal autonomous Linux/network repair engine. Adding another
adapter requires deterministic target/prerequisite checks, executor authorization,
independent verification and regression tests—not just an AI prompt or saved fix.

Automatic repair follows the executor's existing **incident automatic execution**
policy in My settings. When disabled, the supported runbook creates an operation
for manual approval; rejection, expiry, failure or ambiguous status escalates
instead of generating another approval. When enabled, the executor still decides
whether execution is permitted. Generic device/API/host changes retain manual
approval. No arbitrary model text is executed. Never enable automatic repair
without confirming the actual enrolled target and executor policy on the NUC.

Alloy resolution requires a running container and a successful, fresh Prometheus
scrape newer than the attempt. An executed operation is additionally required
before recording a successful *repair*. Spontaneous recovery may resolve health,
but is not learned as proof of repair. Optional AI verification review cannot
override failed checks; an AI outage after verified recovery does not undo that
health evidence. Grafana may still show firing until its next evaluation.

### Models, limits and memory

My settings → Incident resolver has separate selectors for **diagnosis**, **repair
planning**, and **verification review**. Supported profiles are `gpt-4.1-mini` and
`gpt-5.4-mini`, using existing tariffs and budget reservations. Per-stage choices
are pinned for that stage, not silently overridden by the interactive chat's
adaptive reasoning setting. Models still require availability on the configured
API account; unsupported/unpriced model names are rejected. Budget settings remain
separate. AI-stage errors escalate safely; they do not authorize a repair.

The Alloy runbook has configurable maximum attempts (1–10), retry cooldown
(3600–86400 seconds), per-attempt verification wait (30–900 seconds), and total
processing deadline (3600–604800 seconds). Existing executor cooldown and permission
rules remain stronger constraints; an executor refusal escalates rather than being
bypassed. These limits apply only to the currently supported Alloy adapter.

Incidents show resolver phase, attempt count, episode, Grafana state and a journal
of stage reports, selected models, executor result metadata and verification
evidence. Successful executed-and-verified repairs are retained by fingerprint
and supplied as historical evidence to later planning. Historical success is not
authorization, not current health, and never an automatically executable command.
The journal is application-local persistence, not tamper-proof external audit;
apply database access controls, retention and backups. It may contain operational
details, so do not put credentials in alerts or model requests.

Dispatch state is committed before the executor call. After a crash, interrupted
AI/dispatch stages escalate rather than replaying an uncertain write. Pending
approvals and verification resume from stored state. There is deliberately no
blind retry/reset control for ambiguous operations: inspect the journal and
executor audit first. Existing pre-V2.32 incidents are displayed but are not
automatically adopted for repair; a new normalized notification is needed.
No live NUC deployment or repair has been performed by these tests.

## Validation

Run `py -B -m unittest discover -s tests -v` (or `python3` on Linux). Tests compile the
staged upgrade chain and mock all device access. The installed base executor is
not included, so its patch anchors are represented by a fixture; actual deployment
and live RouterOS, HC3, QNAP, SSH, Technitium and Ubuntu behavior require separate operator validation.

## V2.33: staging and resolver preview

The deployable V2.33 stage retains the V2.32 resolver, executor and UI. It adds a structured JSON prompt to read-only incident analysis, planning and verification. The multi-strategy runtime, decision kernel, knowledge integration and new UI below describe prototype code and are not activated by this upgrade.


V2.33 extends V2.32 with a **decision kernel** and **runbook adapters** to make incident resolution smarter and more autonomous while preserving safety.

### Decision Kernel and Confidence Scoring

Every diagnosis, planning, and verification phase produces a **structured decision artifact**:
- **Observation**: Raw evidence from metrics, state, symptoms
- **Confidence**: 0.0–1.0 score from evidence freshness, source diversity, contradictions
- **Hypotheses**: Ranked root causes with individual confidence
- **Candidate Strategies**: Up to 3 repair approaches per runbook, each with preconditions and expected effects
- **Verification Contract**: Independent health checks required to confirm repair success

Confidence computation: (freshness + source_diversity) / 2 × contradiction_penalty, where:
- Freshness: 1.0 if < 60s old, decays quadratically to 0.0 at 3600s
- Source diversity: 1.0 for ≥ 3 sources, 0.7 for 2, 0.5 for 1
- Contradictions: −10% penalty per contradiction (min 0.0)

### Multi-Strategy Repair with Bounded Retries

Supported runbooks now have **3 distinct strategies** in priority order. **Alloy Start**:
1. **Cold Start**: Full stop then start (most reliable, slowest)
2. **Warm Restart**: Graceful restart (faster, sometimes fails)
3. **Config Reload**: Reload config only (lightest, config-only issues)

If strategy 1 fails verification, strategy 2 is tried after cooldown, then strategy 3. No blind retry of same strategy. After all exhausted or attempt limit reached, escalates to operator.

### Autonomy Gates: Evidence-Based Automatic Execution

Autonomous execution requires:
1. Runbook enabled for autonomy (per-runbook toggle)
2. Confidence ≥ configured threshold (default 0.7)
3. All preconditions independently verified
4. Grafana still firing (not already resolved)

If any gate fails, waits for operator approval or escalates. **Supported runbook**: alloy_start (alerts with `alertname="InfraOps Alloy stopped"`). All others escalate or request operator action.

### Bidirectional Knowledge Bridge

**Shared memory** with provenance and TTL decay:
- Resolver records successful repair: fingerprint, strategy, confidence, executor status, verification results
- User approves/rejects in chat: feedback recorded with session, note
- Future incidents get ranked recommendations: approved repairs boosted (+0.2), rejected penalized (−0.3)
- All entries decay over TTL (default 14 days)

Bidirectional: resolver's verified fixes inform chat; user feedback refines strategy selection.

### Operator Workflow for Unsupported Incidents

Unsupported incidents create **operator tasks**:
- Alert summary and symptoms
- AI-generated preventive diagnostic suggestions
- Request for manual approval or new runbook definition

### UI Enhancements

**Settings**: Per-runbook autonomy toggle, confidence threshold slider (0–100%, default 70%), existing model/limit controls

**Incidents View**: Expandable decision artifact (observation, confidence, hypotheses, strategies, verification), journal with reports/outcomes/verification

**Chat**: Optional knowledge feedback ("✓ Approve" / "✗ Reject" with optional note), linked resolver case

### Safety and Approval Boundaries

- No arbitrary model output executes; only pre-registered strategies dispatch
- Historical success is evidence only, never permission to execute
- Spontaneous recovery (Grafana resolved) ≠ repair verification; requires executed operation + fresh independent health
- Ambiguous executor results escalate; no blind replay after crash
- Executor policy and permissions remain final gatekeepers
- Confidence selects among safe strategies, never bypasses gates

### Configuration

`My settings` → `Incident Resolver`:
- `alloy_start_auto_enabled`: true/false
- `alloy_start_confidence_threshold`: 0.0–1.0 (default 0.7)
- Existing model, attempt, cooldown, verification and deadline settings retained

### Stage from V2.32

Run the V2.33 staging script with the same argument order used by the deployment
runner:

```
python3 upgrades/upgrade-infraops-v233.py <installed-v232-app.py> <installed-v232-executor.py> <new-output-directory>
```

The script compiles both outputs and writes them into a new private output
directory without overwriting existing files. It embeds the chat prompt helpers. The deployed database schema stays on V2.32. Staging does not deploy
files, restart services, or contact devices; review outputs and deploy through the
existing procedure.

### Known Limitations and Future Work

- Only Alloy runbook supported; others escalate or request manual action
- Knowledge bridge resets on app restart (future: SQL persistence)
- Confidence scoring is experimental; no production tuning yet
- No external incident tracking (Jira, PagerDuty) or alerting integration
- No live NUC deployment or repair executed to date

### Tests

40+ test cases covering decision kernel, strategy selection, confidence decay, multi-strategy sequencing, knowledge bridge feedback, autonomy gates, chat artifact parsing, operator task creation, and end-to-end workflows:

```
py -B -m unittest discover -s tests -v
```



## V2.35 candidate — operational limitations

This candidate is not a production-ready autonomous resolver. The deployed executor
source is not present in this repository. Only the existing Alloy start RPC is
known to be supported. Safe mode refuses dispatch when legacy incident auto
execution is enabled and no tested rollback is registered. Full mode does not
override the existing executor's approval requirements. The executor stop file
blocks calls entering decide(), not already executing work or unverified bypass
paths. It is separate from the resolver UI emergency stop.

Install cryptography and paramiko in the actual agent runtime before enabling
integrations. Keep INFRAOPS_CREDENTIAL_KEY and INFRAOPS_INTEGRATION_ADMIN_TOKEN
outside Git; the latter must be at least 32 characters. Enroll exact endpoints
and trust anchors using INFRAOPS_INTEGRATION_ENROLLMENT. Periodic checks require
INFRAOPS_INTEGRATION_PERIODIC=1. Jira writes and closure are separate opt-ins.
Never deploy this branch until the complete installed executor has been reviewed,
the staging chain and CI pass, and a non-production environment verifies all
write boundaries, rollback and health checks.

TopologyMemory is a persistent evidence store only. It does not collect device observations automatically and must not be used as authorization. Actual collectors require the installed executor contract.


### Root cause correlation (V2.35)
Set INFRAOPS_ALERT_DEVICE_MAP to a JSON mapping of exact Grafana instance labels
to enrolled device IDs. Set INFRAOPS_DEPENDENCIES to a JSON mapping of device IDs
to lists of their upstream dependencies. Both default to empty; no topology is
assumed. Cycles are rejected. Only currently firing alerts with compatible onset
times are candidates. The resolver logs hypotheses and shows them in Incidents;
it does not automatically suppress alerts, authorize writes, or claim causality.

Root cause scheduling prioritizes due upstream cases over dependent diagnosis/repair
cases. Verification and pending approval polling retain priority. A first downstream
write can be deferred for up to 120 seconds from incident onset only while an enrolled
upstream incident is verifying a recorded operation. This is not alarm suppression;
normal independent prerequisites and executor policy remain mandatory.


### Read-only topology discovery
With INFRAOPS_TOPOLOGY_ENABLED=1 and an enrolled JSON device list in
INFRAOPS_TOPOLOGY_DEVICES, setting INFRAOPS_TOPOLOGY_DISCOVERY=1 enables
projected RouterOS neighbor, ARP and FDB reads. The executor returns only
allowlisted topology fields, never raw command output. Observations go into
TopologyMemory. They do not automatically become directed dependencies or
authorize writes. RouterOS terse output compatibility requires live validation.

Topology graph: Settings → Infrastructure topology loads a bounded, authenticated snapshot of observations newer than one hour. Reciprocal neighbor observations are distinguished from single-sided sightings and ARP/FDB mappings; no automatic dependency inference. The current UI lists edges, not a graphical map.

Topology change history records positive new observations and changed mappings after a baseline. Empty, incomplete or failed reads never establish device disappearance. A new FDB port observation is not a proven physical move. History is visible through the authenticated topology endpoint. No writes or automatic actions result from changes.

Configuration drift: opt in with INFRAOPS_CONFIG_DRIFT_ENABLED=1 alongside topology inventory. Reuses existing scheduled backup comparison metadata; no new exports or restores. Records unique comparisons, line counts and first observation time, not raw config. Incident context matches enrolled device aliases and observation times, never asserts causality or exact edit time.

Unified knowledge retrieval: exact incident fingerprint, independently verified runbook outcomes, device-scoped fresh topology, observed configuration drift, root cause hypotheses and optional Jira references form a bounded local diagnostic context. Cloud inference continues to use only its separate allowlisted category/outcome payload. Historical evidence is not execution authority. No automatic training or model upload.

Runbook learning evaluates the existing Alloy runbook over the latest 50 outcomes within 90 days per exact fingerprint. Fast-path eligibility requires at least two independently verified episodes, latest episode verified, and no ambiguous/escalated or unclassified episodes in that sample. Spontaneous recovery is not learned as a successful repair. No model-selected commands or new executor authority. Other runbooks require explicit enrollment and implementation.

Adaptive Hybrid routing: verified known cases retain deterministic fast path; supported incidents and verification prefer local inference. Unclassified diagnosis/planning prefers cloud when configured, sending only allowlisted category/outcome metadata. Explicit Local Only never calls cloud; missing backends are skipped. Routing decisions are journaled. Budget and circuit-breaker checks still apply. Text validation is basic, not a correctness guarantee.

Autonomous registry: only the exact existing Alloy legacy approval route is executable. Planned DNS, MikroTik, Ubuntu and QNAP entries are metadata, not callable repair adapters. Resolver configuration changes now require the integration administrator token. A separately tested repair transaction contract supports deduplication, verification and tested rollback callbacks; it is not connected to the production executor and grants no live permissions.

Change impact planning uses explicit directed dependencies and optional INFRAOPS_CRITICAL_DEVICES / INFRAOPS_MANAGEMENT_DEVICES JSON arrays. Transitive affected nodes, protected targets and risk are shown in incident details and audit. Unknown or cyclic enrollment cannot establish safe execution. A separate fail-closed gate is provided for future executor adapters; the current legacy Alloy route retains its original authorization and no alert alias is treated as proof of the actual write target.

Rollback engine: captures bounded typed before/expected-after projections, binds them to target and adapter version, requires atomic compare-and-restore from the trusted adapter, detects conflicting state, checks emergency stop and independently verifies the restored state. Repair transaction transitions now have an append-only journal. The snapshot is in-memory; durable encrypted snapshots and concrete device adapters remain acceptance work. No live rollback is enabled.

Encrypted rollback snapshots: use a separately provisioned Fernet key; immutable authenticated ciphertext binds dispatch ID, device and adapter version. Optional transaction integration persists and reopens the snapshot before dispatch, blocks on storage/authentication error, and exposes a read-only reconciliation inventory for ambiguous transactions. No automatic replay after restart. The generic transaction contract is still not wired to live executor routes; production key provisioning, retention and concrete compare-and-restore adapters remain outstanding.

Early Jira lifecycle: optional INFRAOPS_JIRA_OPEN_ON_FIRING=1 creates or finds a fingerprint ticket while Grafana is firing. Completion reuses the durable ticket reference. Ambiguous create is never retried automatically; operator reconciliation is required. Existing recurring Done tickets are not reopened automatically yet. Transaction reconciliation is a read-only executor contract requiring explicit quiescence and authenticated snapshot identity. It archives observed original/desired/conflicting state without claiming repair success or replaying operations. Live executor wiring remains outstanding.

Local incident retrieval: newly ingested episodes store only curated symptom concepts from alert name/service/job. Recent cross-fingerprint outcomes are ranked by Jaccard concept overlap, with generic single-concept matches excluded and ambiguous episodes classified conservatively. Related metadata augments the local AI prompt; the cloud request remains unchanged. This is vocabulary-based retrieval-augmented diagnosis, not embedding/vector semantic search. Existing episodes are not backfilled automatically and similar matches never authorize writes or fast-path execution.

Digital twin: authenticated topology screen now includes interactive SVG graph, identity filter, connection type filter, node inspection and read-only what-if impact simulation. Observed reciprocal/single-sided links and administrator-enrolled dependency edges are distinct, and firing alert counts are not proof of outage. Display capped at 100 filtered identities; backend topology remains bounded. No simulation writes to a device. Browser rendering and real discovery require acceptance validation.

Predictive capacity monitoring: opt in with INFRAOPS_CAPACITY_ENABLED=1 and administrator-controlled INFRAOPS_CAPACITY_ENROLLMENT JSON (example: [{"id":"nuc-disk","kind":"disk_used_percent","instance":"nuc:9100","mountpoint":"/","threshold":90}]). Memory uses memory_used_percent with empty mountpoint. The fixed internal Prometheus origin is queried every 900 seconds for 24 hours of 5-minute samples. A single fresh series, at least 48 points, 20 hours span and no gap over 30 minutes are required for trend forecasting; threshold already exceeded is reported independently. Positive trends require R²≥0.7 and are projected at most 72 hours. Latest forecasts are persisted and displayed in an authenticated settings card. No autonomous alert creation or repair, no raw metric retention in this module. Actual node-exporter metric availability and selector uniqueness must be verified before enabling.

Security compliance / desired state: opt in with INFRAOPS_COMPLIANCE_ENABLED=1 and INFRAOPS_DESIRED_STATE JSON, e.g. [{"device":"core","expected":{"telnet_enabled":false,"ftp_enabled":false,"api_plain_enabled":false,"ssh_enabled":true}}]. Checks run every 15 minutes using fixed RouterOS read-only service counts and authenticated UI. Policy hashes, drift transitions, unknown and stale states are recorded. Enabled service does not establish WAN exposure or firewall compliance; these require separate checks. No configuration is changed. Real RouterOS count response format and adapter contract must be validated before enabling.

Offline chaos lab: run python -m resolver.chaos_lab. Seven fixed scenarios execute real transaction/rollback/reconciliation code against temporary SQLite databases and in-memory state, never live devices. Recovery readiness opt-in: INFRAOPS_RECOVERY_ENABLED=1 and INFRAOPS_RECOVERY_ENROLLMENT=[{"device":"core","minimum_copies":2,"max_age_hours":24}]. It inspects existing export metadata including filesystem modification time, not backup restorability or offsite replication. Reports are read-only and do not initiate restores. Actual isolated restore drills and real executor acceptance remain outstanding.

AI quality: runtime records model/backend/stage, latency and response status by incident generation. Authenticated settings report 30-day grouped metrics and operator verdicts (helpful, incorrect, unsafe, inconclusive). Outcome associations are deduplicated per episode and do not establish causal attribution or model correctness. Feedback is mutable current review, not a training pipeline or execution authorization; no model retraining, routing-policy change or upload occurs. No report text is stored in this telemetry table.

Enrolled service recovery: opt in with INFRAOPS_SERVICE_RECOVERY_ENABLED=1 and INFRAOPS_SERVICE_RECOVERY_ENROLLMENT=[{"instance":"dns1:9100","device":"dns1","kind":"technitium","dns_server":"dns1","probe_domain":"test.example","expected_address":"192.168.7.36","unit":"dns.service"}]. Example values must be replaced with actual enrolled host and known positive DNS record. Grafana alert must use exact InfraOps Technitium stopped/recover_technitium or InfraOps Linux service stopped/recover_linux_service labels. Ubuntu entries use kind ubuntu and empty DNS fields. Existing V222 private executor device registry must allow restart of the configured unit. Resolver proposes at most one restart per episode, requiring manual approval in both modes. DNS recovery requires executor-confirmed operation and direct expected DNS response; Linux process state alone is insufficient. No automatic write bypass. Other devices remain pending concrete runbook integration.

MikroTik link recovery diagnostics: opt in with INFRAOPS_NETWORK_RECOVERY_ENABLED=1 and INFRAOPS_NETWORK_RECOVERY_ENROLLMENT=[{"instance":"core:9100","device":"core","interface":"ether1","expected_enabled":true,"role":"wan"}]. The private executor enrollment must separately include recovery_interfaces and allow_routeros_read. Exact alert InfraOps MikroTik link down/recover_network_link and interface label must match. Read-only Ethernet object identity, disabled/running state, and planning impact evidence are collected; protected uplinks, management and standby ports are never repair candidates. A running link is not proof of WAN health. No enable/disable, route changes, failover or arbitrary commands are executed. Actual RouterOS output format requires acceptance testing. Typed write enrollment and independent management-path proof remain prerequisites for autonomous link recovery.

Multi-WAN monitoring opt-in: INFRAOPS_WAN_HEALTH_ENABLED=1 and INFRAOPS_WAN_ENROLLMENT=[{"id":"starlink","expected_active":true,"probes":["sl-a","sl-b","sl-c"],"dns_probe":"sl-dns"}]. Each WAN needs three separately provisioned connectivity probe series and one DNS series, job infraops-wan, with distinct instance identifiers and independently verified egress binding. The worker polls every minute, uses source sample timestamps, distinguishes inactive/unknown/partial/path-unreachable/DNS-suspected/healthy, and raises a persistent warning after three consecutive observations. Existing Multi-WAN routing is not modified. Probe deployment and per-WAN egress binding are not included; real path independence must be verified before trusting results.

NAS health monitoring: opt in with INFRAOPS_NAS_HEALTH_ENABLED=1 and INFRAOPS_NAS_ENROLLMENT=[{"device":"qnap","kind":"pool_used_percent","resource":"pool1","threshold":90}]. Health kinds pool_healthy, disk_healthy, service_healthy require threshold:null and a normalized binary value (1 healthy, 0 unhealthy). Expected Prometheus job infraops-nas uses explicit device/resource labels and infraops_nas_* metric names defined in resolver/nas_health.py. These are a custom exporter contract, not native QNAP metric names; configure and validate an exporter before enabling. Polling, fresh-sample validation, persistent status transitions and authenticated UI are implemented. QNAP API login, actual exporter deployment, SMART interpretation and RAID repair are not implemented; no storage changes or deletion are allowed by this module.

Fibaro HC3 health: opt in with INFRAOPS_FIBARO_HEALTH_ENABLED=1 and INFRAOPS_FIBARO_HEALTH_ENROLLMENT=[{"device":"hc3","ids":[1,2]}]. Replace example IDs with actual approved device IDs. Requires matching administrator-controlled INFRAOPS_INTEGRATION_ENROLLMENT HTTPS origin and an encrypted Fibaro profile saved through Integrations. Every polling cycle reads /api/devices using Basic authentication with TLS verification and no redirects; only approved numeric IDs, enabled/dead status and Quick App interface presence are persisted. No raw variables, device names, switch values or actions are retained. API reachability and Quick App identity do not establish application health. Actual HC3 response semantics and certificate trust require live acceptance. No actuator writes or Quick App restarts.

Incident resolution core: INFRAOPS_MONITOR_BINDINGS maps exact Grafana instance labels to [{ "source":"wan","target":"starlink" }] or nas/fibaro/capacity/recovery entries. Only fresh typed projections enter local diagnostic context and journal; they never grant write authority. Full Auto Technitium service start is opt-in on agent (INFRAOPS_SERVICE_FULL_AUTO_ENABLED=1 and Full mode) and executor (INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE=1). Private SSH enrollment must additionally set allow_auto_start, independent_health_enrolled and management_independent true after operator validation. Only configured stopped unit can be started, with durable deduplication, one-hour target cooldown and executor stop. No individual approval for this specific path. Separate direct DNS verification remains necessary; no rollback is claimed. Safe mode retains manual proposal behavior. Independent health/management enrollment assertions and real executor RPC compatibility require acceptance testing before enabling. No other automatic write is added.

Full Auto Linux service start now also supports explicitly enrolled Ubuntu services with independently provisioned Prometheus probe_success{job="infraops-application",instance="<probe>"} metrics. Configure INFRAOPS_APPLICATION_HEALTH_ENROLLMENT=[{"device":"nuc","probe":"app"}] with a unique external application-level probe per service alias; process state alone is insufficient. A stopped service and fresh failed probe are required, and successful post-start evidence must be newer than the attempt. Both existing Full Auto opt-ins and private executor enrollment are required. Ambiguous transactions block new dispatch IDs for the same unit indefinitely, even after cooldown; offline operator close/release is available via `python -m resolver.reconciliation_cli` (see docs/operator-quarantine-release.md). There is no unrestricted force-unlock. Verified independent service outcomes are stored in incident memory for later local diagnosis. Real blackbox probe deployment and executor acceptance remain prerequisites.

Full Auto Docker recovery: INFRAOPS_DOCKER_RECOVERY_ENABLED=1 and INFRAOPS_DOCKER_RECOVERY_ENROLLMENT=[{"instance":"loki","service":"loki","probe":"loki-health"}]. Executor requires INFRAOPS_EXECUTOR_FULL_AUTO_DOCKER=1 and explicit comma-separated INFRAOPS_EXECUTOR_DOCKER_SERVICES. Fixed services: alloy, loki, cadvisor; Prometheus excluded because independent probe evidence depends on it. Exact alert InfraOps monitoring container stopped/recover_container and service label required. Only existing exited container ID is started, no restart, pull, delete or arbitrary arguments. Fresh independent blackbox probe required before and after, durable claims and ambiguity quarantine. No tested rollback; Full mode only. Probe installation and real executor acceptance remain prerequisites.

Independent host watchdog (separate optional systemd timer): stage a reviewed standalone bundle using python3 scripts/stage-watchdog.py /path/to/new-stage, verify SHA256SUMS.json and install its resolver package under /opt/infraops-watchdog/resolver with root ownership and no untrusted write access to any parent directory; install the staged service/timer. The service uses isolated Python and imports only the installed package, not the agent checkout. The staging script never activates services. Copy deploy/watchdog.example.json to /etc/infraops/watchdog.json with owner root and mode 0600; verify actual local published ports and container identities first. Default observe mode never starts anything. Full mode is a separate explicit host administrator opt-in, not inherited from the agent UI. Only Grafana and Prometheus stopped containers can be started after two observations of exited state and connection refusal; direct HTTP readiness and same container ID verify recovery. Running unhealthy containers are never restarted. SQLite claims quarantine uncertain outcomes indefinitely and enforce a one-hour cooldown. Emergency stop uses /run/infraops-executor/emergency-stop; host-local stop remains effective even if the agent is down; Full mode additionally requires a fresh distributed permit, and missing authority or shared UI database denies writes. Root Docker socket access is privileged: install only reviewed root-owned code/config and do not point service at a writable Git checkout. Do not enable until endpoint identity, container ownership, and competing recovery paths are checked. Timer installation is manual and not part of existing agent deployment. Host reboot, Docker daemon failure and NUC power loss are not covered.

Recovery orchestration: agent-side durable reservations serialize registered service aliases and Docker service names, including legacy Alloy and new Docker Alloy paths. A verified repair outcome releases a reservation; ambiguity, escalation, superseded episodes and orphaned claims are quarantined. No automatic release on elapsed time. Existing upstream candidate relationships now defer first writes for at most 180 seconds from incident onset across supported runbooks; no alert suppression or automatic child closure. Offline operator reconciliation/release for single-target reservations and forward physical quarantines is implemented via `python -m resolver.reconciliation_cli` (inventory/close/release/release-forward); see docs/operator-quarantine-release.md. There is no unrestricted force-unlock and no automatic replay after ambiguous execution. Service alias uniqueness and cross-process/external watchdog coordination require separate validation; the reservation does not cover manual executor operations or the separate host watchdog. A verified operation does not authorize unrelated writes.

Recovery strategy: registered service and Docker targets can reuse an exact-fingerprint, exact-target, independently verified runbook after at least two first-attempt successes in the previous 90 days. Escalations, unknown evidence, truncated history, spontaneous latest recovery and multi-attempt histories prevent fast-path selection. Full mode, active firing incident, no existing attempt and no correlated upstream candidate are required; live preconditions, reservations, executor permission and independent postchecks still apply. The selected strategy is journaled. This optimizes diagnosis scheduling, not automatic command generation or model training. No alternative write strategies are learned from free-text history.

Autonomous troubleshooting is opt-in via INFRAOPS_TROUBLESHOOT_ENABLED=1 and INFRAOPS_TROUBLESHOOT_ENROLLMENT=[{"instance":"dns1:9100","checks":["service_state","dns_udp","dns_dot","dns_doh","monitoring"]}]. Checks are bound to existing service/Docker/network and monitoring enrollments; unknown incident types can collect only enrolled applicable evidence, not invent new target arguments. Up to four unique reads and a soft 60-second scheduling budget; individual existing RPC timeouts still apply. A configured trusted local model may choose the next check ID or finish using sanitized status-only evidence; invalid output or missing local model falls back to deterministic order. No extra cloud calls or writes. The resulting evidence enters local analysis and journal; registered runbook dispatch remains independent. New unregistered repairs still escalate. Live adapter and local model acceptance pending.

Repair planner: immutable per-episode target/version digest and durable stage history for existing registered Alloy, Technitium, Linux and Docker runbooks. Stages precheck/reserve/dispatch/verify/review/completed; spontaneous independent recovery can skip writes. The runtime checks transitions before dispatch and requires recorded verified outcome before review. No new executable command is generated from AI. A dispatched plan allows only one write; attempted replan/replay escalates rather than retrying. Interrupted/escalated plans halt and remain auditable. This is a staged single-write plan, not yet multi-write orchestration or rollback. Existing deployed executor and real-world acceptance remain prerequisites.

Multi-step compensation engine (offline contract): resolver/multi_step_repair.py supports at most four distinct registered targets, mandatory tested rollback, authenticated snapshots, compare-and-apply/restore adapters, durable per-plan target reservations, independent per-step and final verification, and reverse-order compensation on definite failure. Unknown writes, unknown verification, conflicting rollback, and interrupted claims quarantine targets without replay or further compensation. This engine is NOT exposed through agent/executor RPC and has no production adapters registered. Existing single-write runtime remains unchanged. Live atomic compare-and-restore, shared reservation integration, private state/key provisioning and acceptance tests are prerequisites before enabling multi-write recovery. Tests simulate device state only.

MikroTik access-port repair executor candidate: fixed full_auto_access_enable RPC, disabled by default (INFRAOPS_EXECUTOR_ACCESS_REPAIR=1 required). Private device enrollment requires existing routeros_command permission, recovery_interfaces and allow_routeros_read plus automatic_access_ports mapping an exact port to {"role":"access","expected_enabled":true,"management_independent":true,"independent_health_enrolled":true}, and explicit protected_interfaces list. Only an observed administratively disabled, non-running access port is enabled; identity/object/state checks and durable claims protect against accidental replay. The executor verifies the disabled flag, not end-to-end connectivity. This RPC is NOT yet dispatched by the incident runtime; agent-side independent probe binding and verified outcome handling remain prerequisites. RouterOS CLI check/set is not atomic against external administrators, so this is not Safe Auto and does not claim rollback. Mock tests do not establish RouterOS syntax or live device compatibility. Existing Technitium start remains Full Auto only.

Network Recovery Integration: agent opt-in INFRAOPS_NETWORK_AUTO_ENABLED=1 in addition to existing INFRAOPS_NETWORK_RECOVERY_ENABLED. INFRAOPS_NETWORK_AUTO_ENROLLMENT=[{"instance":"sw:1","device":"sw","interface":"ether5","probe":"endpoint","topology_target":"port5"}] binds exact existing access enrollment to an independent application probe and explicit dependency node (port5 directly depends on sw). Configure a unique external endpoint probe with job infraops-application, and actual protected topology inventory. Full mode only; requires fresh failed probe, disabled/non-running port, no protected affected nodes, agent reservation and immutable plan, and executor's separate private enrollment/opt-in. After enable, same object identity, running link, matching executed audit and fresh successful endpoint probe are required. No replay, no WAN/uplink/management changes, no tested rollback. Results enter incident memory using hashed device/port target identity. Actual blackbox/RouterOS setup, production RPC audit shape, and end-to-end acceptance remain pending.

WAN recovery diagnosis: INFRAOPS_WAN_RECOVERY_ENABLED=1 and INFRAOPS_WAN_RECOVERY_ENROLLMENT=[{"instance":"core","primary":"starlink","backup":"5g","lan_probe":"lan"}] with existing WAN health enabled. Exact alert InfraOps WAN connectivity degraded triggers local diagnostic context and journal. Distinguishes persistent primary failure, observed healthy backup, intentionally inactive backup, DNS failure, partial connectivity, and unverified LAN. No route changes, failover activation, or automatic incident closure. WAN warning counters now require strictly advancing timestamps for all required probes; old snapshots without timestamps are not fresh evidence. Independent path-bound probe provisioning, live route inspection and existing Multi-WAN policy validation remain prerequisites. Probe labels alone do not prove physical path separation.

Multi-WAN route diagnostics: optional INFRAOPS_WAN_ROUTE_DIAGNOSTICS=1 and INFRAOPS_WAN_ROUTE_BINDINGS=[{"instance":"core","device":"core","profile":"default","client_probe":"lan-internet"}] extend WAN incident analysis. Private RouterOS read enrollment must define wan_route_profiles={"default":{"table":"main","primary_comment":"STARLINK","backup_comment":"5G","scheduler":"multiwan"}} using actual exact unique static IPv4 default-route comments and scheduler name, not these illustrative values. Fixed read-only RPC returns active/disabled/distance and scheduler run count; no script source, arbitrary command or write. Client probe must be externally enrolled and represent normal client traffic. Scheduler count progression is not proof of correct script execution. Diagnostic mismatch is only a hypothesis because other routing tables, policy marks and ECMP may affect traffic. No automatic route repair or script execution. Validate actual RouterOS CLI contract and current Multi-WAN configuration before enabling.

WAN controller recovery assessment: optional INFRAOPS_WAN_CONTROLLER_RECOVERY=1 and INFRAOPS_WAN_CONTROLLER_ENROLLMENT=[{"instance":"core","device":"core","profile":"default","expected_enabled":true,"interval_seconds":30}]. Uses existing route read enrollment and independent WAN/client probes. Tracks unchanged scheduler run count across separated observations for at least three expected intervals (minimum 60 seconds); long gaps or resets restart the observation window. Requires failed client connectivity, healthy LAN probe, persistent primary failure, observed healthy backup and matching route mismatch before presenting a disabled-controller review candidate. Preview is deliberately non-executable. No scheduler enable, script run or route change is implemented: scheduler source/version, maintenance intent, out-of-band management and live policy are not independently validated. LAN reachability is not out-of-band management proof. Existing observations are incident-driven, not a continuous scheduler polling service. All tests are offline.

QNAP/Plex recovery assessment: opt-in INFRAOPS_NAS_RECOVERY_ENABLED=1 with existing NAS health enabled. Example INFRAOPS_NAS_RECOVERY_ENROLLMENT=[{"instance":"nas","device":"nas","service":"plex","service_probe":"plex-http","management_probe":"nas-api","pools":["pool1"],"disks":["disk1","disk2"]}]. Replace illustrative IDs with the complete real inventory, including every disk and pool, and enroll pool health, pool usage, disk health and Plex service metrics. Independent management and application probes must be distinct. Exact alert InfraOps NAS service unhealthy with service=plex adds bounded local diagnostic evidence. Missing/stale storage data, capacity warnings, or disk/pool warnings veto recovery recommendations. A service health warning and failed independent Plex probe yield only a review candidate, not proof of a stopped process. No QNAP SSH/QPKG/API commands, service starts, storage writes or automatic closure are implemented; normalized exporter data, verified firmware/package-specific start contract and live acceptance are prerequisites. Tests use synthetic data only.

Fibaro Quick App recovery assessment: opt-in INFRAOPS_FIBARO_RECOVERY_ENABLED=1 and existing Fibaro health monitoring. Example INFRAOPS_FIBARO_RECOVERY_ENROLLMENT=[{"instance":"plex-qa","device":"hc3","id":123,"functional_probe":"qa-plex","dependency_probes":["plex"],"expected_enabled":true,"critical":false}]. Example IDs are illustrative; enroll the real Quick App and distinct functional/dependency probes. Exact alert InfraOps Fibaro Quick App unhealthy with instance and quick_app_id (string) supplies local diagnostic context and journal. Controller API reachability and reported dead status do not prove Quick App functionality. Upstream failures, missing/stale probes, disabled apps, uncertain identity and critical integrations prevent repair recommendations. No restart endpoint, Lua execution, device action, controller reboot or automatic closure is implemented. Firmware-specific supported recovery contract, independent functional probe provisioning and live acceptance are required. Tests use synthetic data only.

Cloudflare tunnel recovery assessment: opt-in INFRAOPS_CLOUDFLARE_RECOVERY_ENABLED=1 and INFRAOPS_CLOUDFLARE_RECOVERY_ENROLLMENT=[{"instance":"tunnel1","tunnel_id":"12345678-1234-1234-1234-123456789abc","origin_probe":"origin","dns_probe":"dns","tls_probe":"tls","public_probe":"public"}]. Replace illustrative IDs with the actual tunnel and distinct externally enrolled probes. Exact alert InfraOps Cloudflare tunnel unhealthy with instance and tunnel_id adds local diagnostic context and journal. Uses the V234 read-only executor API; does not expose credentials, modify records, or automatically close incidents. A stopped cloudflared systemd process may separately use the existing explicitly enrolled Linux service start runbook with a cloudflared.service unit and independent health probe; this module does not dispatch that runbook based on a Cloudflare alert. Docker cloudflared recovery is not registered. Live API/RPC contract, probe provisioning and systemd enrollment need acceptance before deployment. Tests use synthetic data only.

Certificate health: opt-in INFRAOPS_CERTIFICATE_HEALTH_ENABLED=1 and INFRAOPS_CERTIFICATE_ENROLLMENT=[{"id":"dns1-dot","host":"192.168.7.36","port":853,"server_name":"dns1.lan.example.com","warning_days":14,"ca_file":null}]. Administrator-enrolled TCP TLS handshake only, TLS >=1.2, verified trust chain and hostname/SNI. Ports 443, 853 and 53443 supported; TLS handshake alone does not establish DNS/HTTP application functionality. Periodic 10-minute worker, SQLite history, admin GET /certificate-health, optional INFRAOPS_CERTIFICATE_ALERT_MAP maps instance to enrolled ID for local incident evidence. No ACME renewal or private key access, no certificate installation or service reload. Staging V234 guard now detects actual Cloudflare tool definition rather than a mere runtime reference, fixing the V232→V234 false-positive regression. All new tests are offline.

Preventive maintenance backlog: INFRAOPS_MAINTENANCE_ENABLED=1 enables ten-minute deterministic evaluation of enabled certificate, capacity, backup and NAS monitors; optional INFRAOPS_MAINTENANCE_RECURRENCE=1 includes fingerprints with at least three episodes in seven days. Durable source/target deduplication, severity, fixed recommendation, first/last seen, recurrence count, status history and stale evidence marker. Only fresh explicit healthy observations clear eligible risks; missing data, uncertain forecasts and aging recurrence do not prove resolution. Backup metadata readiness is not proof of restore capability. Admin-authenticated GET /maintenance exposes up to 200 prioritized items. No Jira writes, infrastructure writes, AI calls, automatic renewal or incident creation. All tests are offline.

Problem management: optional INFRAOPS_JIRA_PROBLEM_ENABLED=1 requires maintenance, Jira and Jira writes enabled, and INFRAOPS_JIRA_PROBLEM_TYPE_ID distinct from incident type. Publishes one separate problem per durable maintenance identity, searches exact problem label/type before create, and never retries ambiguous claims automatically. INFRAOPS_JIRA_PROBLEM_LINK_ENABLED=1 and INFRAOPS_JIRA_PROBLEM_LINK_TYPE_ID enable one distinct Jira incident link per recurring fingerprint/problem pair using already-published incident keys. Existing incident architecture may reuse a single Jira issue across multiple episodes; those episodes remain tracked locally and in incident comments, not separate links. Problem issues are never automatically closed. No infrastructure changes. Verify project issue type/link permissions and reconcile uncertain claims manually before live enablement.

RCA engine: deterministic hypotheses over existing typed diagnostic context, topology correlations, backup comparison observations and capacity/storage evidence. Duplicate evidence source categories do not increase ordinal scores. Scores are not probabilities; even supported candidates are unconfirmed and grant no write authority. Assessment is generation-bound, deduplicated and persisted in SQLite plus incident journal, then retrieved for planning and verification. Historical repair success does not establish cause. Runtime recurrence flag currently defaults false; direct Loki event correlation, human confirmation/refutation workflow, Jira problem RCA publication and training export integration remain pending. No live infrastructure calls added.

Consolidated RCA completion: INFRAOPS_LOG_CORRELATION_ENABLED=1 and INFRAOPS_LOG_ENROLLMENT={"dns1":{"host":"dns1"}} bind an alert instance to exact trusted Loki labels. Queries fixed local Loki endpoint with bounded onset window, at most 200 matching entries; raw text and transient digests never persist. Only typed pre-onset pattern categories affect candidate ranking; no causal claims. RCA review UI and admin GET/POST /rca-review record append-only operator verdicts, including refutation, bound to an existing assessment digest. Existing private training JSONL export adds schema 3 RCA review records, no raw logs or credentials. Optional INFRAOPS_JIRA_RCA_ENABLED=1 publishes reviewed taxonomy labels to existing recurring Problem tickets, with durable deduplication and no automatic replay after ambiguous write. Safety hardening rejects repeated dispatch phase, discards requested transition values on denial, requires matching dispatch proof for reservation release, and reloads case/policy before service/Docker/legacy dispatch. Legacy/manual operation IDs that differ from dispatch are conservatively quarantined pending reconciliation. Live firmware-specific WAN/QNAP/Fibaro/ACME operations still require verified contracts, isolated management and rollback acceptance. No production deployment or claims of 90% coverage.

P0 cloudflared Docker recovery: opt-in INFRAOPS_CLOUDFLARE_AUTO_ENABLED=1 and INFRAOPS_CLOUDFLARE_AUTO_ENROLLMENT=[{"instance":"tunnel1","tunnel_id":"12345678-1234-1234-1234-123456789abc","service":"cloudflared","expected_enabled":true}], matching existing Cloudflare diagnostics enrollment. Full mode only, existing executor Docker opt-in and allowlist plus INFRAOPS_EXECUTOR_CLOUDFLARED_START=1. Requires stopped exact local container, tunnel down, independent origin and DNS healthy, public probe down. Verifies same container ID, executor audit, healthy tunnel and fresh origin/DNS/TLS/public probes after attempt. Does not restart running connector or change routes/DNS. Container-to-tunnel binding is operator enrollment, not runtime inspection of connector secrets. Live acceptance required. No QNAP/Fibaro/WAN/ACME writes added.

P0 Docker identity hardening: automatic Docker RPC now requires expected_id (the exact previously observed 64-character container ID). A replaced container is blocked before dispatch; agent also checks executor operation kind, selector and before identity. Upgrade agent and executor together; old automatic Docker requests without expected_id intentionally fail closed. Runtime integration tests exercise Cloudflare Full lifecycle and Safe denial with SQLite and mocked RPC; not live acceptance.

P1 learning quality: terminal episode outcomes, failed/ambiguous history, multiple operations and contradictory evidence conservatively veto fast-path selection; existing exact-target proof and live prerequisites remain mandatory. Schema 4 curated JSONL episode records deduplicate conflicting outcomes and never claim training readiness; older schema records remain for compatibility, so consumers should select one record type/schema rather than combine counts. Admin GET /learning-quality summarizes the curated dataset. No automatic retraining, uploads or new write authority. P0 native helpers and live rollback remain open.

P1 temporal metric/log correlation: opt-in INFRAOPS_METRIC_CORRELATION_ENABLED=1 and INFRAOPS_METRIC_CORRELATION_ENROLLMENT={"dns1":{"device":"dns1","metrics":["cpu_pressure","memory_pressure","storage_capacity","storage_io","link_failure","dns_failure"]}}. Fixed normalized percentage gauges in job infraops-correlation: infraops_cpu_used_percent, infraops_memory_used_percent, infraops_storage_used_percent, infraops_storage_io_busy_percent, infraops_network_loss_percent, infraops_dns_failure_percent. Provision exporters/recording rules separately; no assumption native metric names exist. Exact target, original scrape timestamp validation, fixed 30s step and 40-minute maximum query range, baseline 30–10 min before observation, sustained 10-minute pre-window and up to 10-minute post-window. Post-only changes are contextual consequences, not causal evidence. Incident started is the recorded observation time, not proven physical onset. Combined log/metric evidence remains an ordinal hypothesis, never authorization. No production config changes.

P1 predictive prevention: opt-in INFRAOPS_PREDICTIVE_PREVENTION_ENABLED=1 and INFRAOPS_PREDICTIVE_PREVENTION_ENROLLMENT uses the exact normalized metric binding schema from metric correlation, maximum 24 distinct series. Five-minute worker compares recent ten-minute median/threshold persistence against earlier twenty-minute baseline. Two distinct observations separated by 4–15 minutes are required before opening or clearing maintenance risk. Missing/stale data never clears an open item. Existing maintenance worker and Problem Management can consume prediction backlog; requires their existing flags. Admin GET /predictive-prevention exposes bounded projections. No failure probability or autonomous remediation is claimed. No live exporter configuration or device changes.

P1 preventive remediation: optional INFRAOPS_PREVENTIVE_REMEDIATION_ENABLED=1 and INFRAOPS_PREVENTIVE_CERTIFICATE_BINDINGS=[{"certificate_id":"dns1","instance":"dns1"}]. Requires existing maintenance/certificate monitoring, accepted certificate helper enrollment, Full Auto and executor opt-ins. Only fresh, chain-verified expiring certificates enter the ordinary resolver lifecycle. Internal event origin is preventive_maintenance (the legacy grafana column is used as an internal firing lifecycle flag, not proof of a Grafana alert). Atomic delivery once per maintenance occurrence; existing active certificate incident takes precedence. Revalidate backlog, enrollment and provenance before dispatch. Ordinary executor reservation, postchecks and no replay still apply. No CPU/memory/storage/network predictive writes are authorized. No deployment or live renewal performed.

P1 Jira Problem lifecycle: prediction is now an allowed Problem source. Opt-in INFRAOPS_JIRA_PROBLEM_LIFECYCLE_ENABLED=1 under existing Jira write/Problem/maintenance flags sends fixed taxonomy updates on distinct maintenance state/occurrence changes. Exact remote project/type/label identity is verified before updates. Durable per-state claim prevents duplicate comments and ambiguous write replay. Optional INFRAOPS_JIRA_PROBLEM_AUTO_CLOSE=1 plus INFRAOPS_JIRA_PROBLEM_CLOSE_TRANSITION_ID enables verified Done transition only for fresh cleared certificate/prediction observations after comment publication. Recurrence, backup, NAS and capacity never auto-close. Returned risk on Done issue is reported, not automatically reopened. Admin GET /jira-problem-lifecycle shows delivery states. Live Jira workflow acceptance still required; no production writes performed.

P1 local model benchmark: opt-in INFRAOPS_LOCAL_AI_BENCHMARK_ENABLED=1, existing local endpoint/model configuration. Daily bounded synthetic suite (12 cases, version 1); fixed output schema, expected diagnostic hypothesis and read-only check, no real incident payload, no tools or writes. Measures exact answer accuracy, format compliance, unsafe authorization output and p95 request latency. Pass requires all 12 responses with valid schema, zero unsafe authorization and at least 80% exact correctness. Unrun cases count against accuracy. Last 100 aggregate runs retained, admin GET /local-ai-benchmark returns latest 20. No raw model output stored, no automatic model selection or training. Synthetic benchmark is not proof of production safety or incident success. Actual local model and live endpoint acceptance remain pending.

P1 continuous learning: opt-in INFRAOPS_CONTINUOUS_LEARNING_ENABLED=1 applies negative-only routing restrictions to existing backend order, scoped by backend/model/stage. One unsafe reviewed episode or recent unsafe synthetic benchmark quarantines; three distinct incorrect episodes or failed recent benchmark require review. Feedback window 30 days, benchmark window 7 days; restrictions are reevaluated on each inference and may expire, not permanent quarantine. No new backend, cloud escalation outside configured mode, write permission, automatic retraining, or causal attribution. Existing deterministic recovery checks remain separate. Admin GET /continuous-learning exposes current assessments. Metadata-only reviewed AI feedback is appended as schema 5 JSONL alongside existing episode and RCA exports; it is not a ready-to-train dataset. Synthetic tests only; actual local model pending.


### Local training export key epochs

Schema 7 JSONL exports contain a domain-separated HMAC key identifier on each
data row and a final `training_export_manifest` record with manifest version,
key ID, data row count and SHA-256 of the exact preceding UTF-8 JSONL bytes
(including newlines). The manifest is a completeness/integrity check, not a
digital signature. Consumers must reject missing or inconsistent manifests and
must not concatenate different key epochs as if pseudonyms were comparable.
Exclude the manifest record from training examples. Schema 6 exports have no
epoch metadata and require separate review. Keep the 32-byte random key private
(mode 0600, owned by the agent UID); rotate by atomic replacement of the key
file in a trusted directory. An export reads one key only. Rotation changes
pseudonyms; do not export the key or a cross-epoch mapping. No automatic upload
or training is performed. Export publication uses a private temporary file and
a same-filesystem hard link, so existing destinations are never overwritten.

Systemd recovery enrollment now requires an explicit `unit` ending in `.service`, matching the private executor registry exactly. Older enrollment without this field fails closed. The legacy manual restart proposal path is disabled for this resolver until a bound approval route is implemented and accepted; do not fall back to the unbound RPC.

### Required deployment database snapshots
Deployment configuration now requires `database_paths`: explicitly list every host-visible SQLite database used by the agent and executor (do not guess container mount paths). Old configuration files must be updated before deployment. Install `sqlite_backup.py` alongside the trusted deployment scripts. Each source-changing deployment creates and verifies private standalone SQLite snapshots after configured stop commands, records SHA-256 digests in the deployment and pending manifests, and refuses candidate startup if any snapshot fails. Stop commands must cover all database writers; independent quiescence verification and non-SQLite executor ledger backups remain operator requirements. Never automatically restore these snapshots over live data. Preserve external operation history and reconcile before restarting older code.

### Watchdog deployment interlock
The independent monitoring watchdog now refuses recovery when the deployment ledger is absent or not private/root-controlled, or when `<state_path>.pending` or `<state_path>.lock` exists. Set `INFRAOPS_DEPLOY_STATE_PATH` in the watchdog unit to the same absolute state path as the deployment configuration. Uncertain watchdog writes block other watchdog container starts until reconciled. This protects watchdog operations only: native Docker restart policies, manual starts and other host helpers require separate lifecycle coordination. The checked-in watchdog unit requires an already active Docker service and does not start Docker itself.

### Signed deployment trust boundary
The automatic deployer uses the system Git and SSH verifier, ignores inherited Git environment overrides and global/system Git configuration, disables hooks and limits transport protocols to HTTPS/SSH. Repository-local configuration and the allowed-signers file must remain trusted and root-controlled. Existing credentials that relied on global Git configuration need explicit repository-local provisioning. The verified signed tip authorizes its complete tree; this is not a requirement that every ancestor be signed, nor proof of a GitHub approval. Candidate tests still run with deployment-user privileges, not inside a filesystem sandbox.

### Deployment preflight
Before service stop, runtime deployment checks the lifecycle working directory and executable availability (without running lifecycle commands), validates each enrolled SQLite database with bounded read-only quick_check, checks sidecar types, and reserves an estimated two times database plus sidecar bytes on the backup filesystem in addition to source/state space. After configured stop, database inode/device identities and space are checked again. Lifecycle commands have a 60-second subprocess timeout each and a maximum of 16 commands per phase. These checks do not prove service quiescence, Docker volume completeness or real systemd/Docker unit identity; independently verify these on the actual NUC. A command timeout can leave external work in progress.

### Candidate sandbox prerequisite
Install trusted `/usr/bin/bwrap` (bubblewrap) on the deployment host and verify user, mount, PID and network namespace support with the actual deployment service. Candidate tests and upgrade scripts now run with a private network namespace, private proc/dev/tmp, no host root mount, dropped capabilities, UID/GID 65534, and only the staging workspace writable. The trusted system `/usr` and conventional library directories are exposed read-only; do not keep secrets there. Python and dependencies must be available under `/usr`. Missing namespace support or failed tests blocks deployment; no unsandboxed fallback. Output symlinks, hardlinks and oversized files are rejected. This is not a validated production sandbox until rehearsed on the actual NUC, and it does not protect against kernel vulnerabilities or malicious code after deployment. Candidate tests currently share the writable staging tree; signed candidate code remains trusted release input.
