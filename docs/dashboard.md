# Dashboard deployment

One deployment manages one fleet. All users allowed into the console have administrator privileges. For a closed network, follow [Self-host on premises](onprem.md). For Cloudflare, use two distinct hostnames on a zone you control.

## Protect the console first

1. In Zero Trust, create a **self-hosted Access application** covering the entire `console.example.com` host, including assets and `/api/*`. Allow only the intended administrator group. Require MFA at your identity provider. Do not configure a bypass policy.
2. Copy the application's **AUD** and team issuer (`https://your-team.cloudflareaccess.com`). The Worker verifies the signed Access assertion, issuer, audience and expiry. An email header alone will not authorize a request.
3. Use `agents.example.com` for machines. Keep it outside the Access login application, including any wildcard policies. It exposes only `GET /install.sh`, release downloads, `POST /v1/enroll` and the authenticated [agent API](control-plane-api.md). Add rate limits for failed enrollment and agent traffic at the zone. Exclude bearer headers from logging. Keep `workers_dev` and preview URLs disabled.

## Deploy with Wrangler

Use a Git checkout with Node 24 LTS, npm and Go 1.22 or newer. Start with two unused hostnames. From the repository root:

```sh
npm ci
npx wrangler login
npm run deploy
```

Enter the console and agent hostnames, team name (or issuer URL) and application AUD. If you belong to multiple accounts, select the account by ID. Confirm the account and hostnames before continuing.

The command builds the dashboard and both agent binaries, validates the bundle, creates or reuses a D1 database and two queues, applies migrations, deploys both custom domains and initializes `ALERT_KEY` if absent. The agent binaries ship as Worker assets and are served by digest. No R2 subscription or GitHub release is required. Resource names derive from the console hostname. Use `npm run deploy:check` for a dry run without signing in or modifying cloud resources.

**Save the generated files.** Keep `wrangler.production.json` with the deployment and store the printed `data/yellowbird-….key` securely in a password manager. Both paths are ignored by Git. Use `npm run deploy` for updates or to resume an interrupted setup. The script regenerates bindings from the project, preserving the saved account, database ID, hostnames, Access settings and optional `vars.ALERT_HOSTS`. Changing the console hostname creates a different resource name and requires a planned migration.

**Verify after DNS and certificates activate:**

1. In a private browser window, `https://console.example.com/` must require Access sign-in. Sign in as an allowed administrator and confirm the fleet loads.
2. `https://agents.example.com/api/dashboard` must return 404. `https://agents.example.com/install.sh` should return Bash with no login redirect. If a wildcard Access application covers this host, correct its scope.
3. Enroll a test canary and check its first heartbeat and configuration revision. Send a test notification after configuring a destination.

**Automation:** use a scoped `CLOUDFLARE_API_TOKEN` with Worker deployment, custom domain, D1 and Queues permissions for the target account and zone. Supply `CLOUDFLARE_ACCOUNT_ID`, `ADMIN_HOST`, `AGENT_HOST`, `ACCESS_ISSUER` and `ACCESS_AUD` for a first noninteractive deployment. Preserve the initial encryption key backup outside ephemeral CI storage. Prefer doing the first setup interactively.

### Existing manual deployments

Keep using `wrangler.deploy.jsonc` for fleets created with the earlier manual instructions. Keep your current account, domain, database, queue and Worker names. To switch from R2 to bundled binaries, remove `r2_buckets` from that config and run:

```sh
npm run release
npm run build
npx wrangler d1 migrations apply DB --remote -c wrangler.deploy.jsonc
npx wrangler deploy -c wrangler.deploy.jsonc
```

Alternatively, keep the `BINARIES` binding and upload both binaries to `agents/<sha256>` in your existing bucket before deploying. To use a published GitHub release, build with `YELLOWBIRD_RELEASE=agent-vX.Y.Z npm run build` and omit the R2 binding. The release workflow runs on `agent-vX.Y.Z` tags. Regenerate pending commands if the installer changes.

## Operator workflow

Use a dedicated Linux x86_64 or ARM64 host running systemd. Install Bash, sudo, curl, CA certificates, GNU coreutils, flock (util-linux), getent and useradd. A fresh install creates a dedicated service account, writes a root-owned configuration accessible to the service group, installs `canary.service`, starts it and enables it at boot. The unit grants `CAP_NET_BIND_SERVICE` and `CAP_NET_RAW` for low ports, SYN and ICMP monitoring. The token can remain in shell history or clipboard history; use a private terminal and clear it after enrollment.

In **Canaries**, choose a row to inspect status, issue a new token for a pending installation, edit service bindings or remove the canary. Pending tokens expire after 15 minutes. Tokens and agent credentials are stored as hashes. An interrupted installation after exchange needs a new canary registration; inspect any partially installed files before retrying.

Polling and heartbeats run every 30 seconds. If the reported revision remains pending, check `journalctl -u canary` for port conflicts or an invalid local address. Removing a canary deletes its alert history and revokes the credential; also run `sudo systemctl disable --now canary` on that host. The agent continues working offline with its last known configuration.

### Upgrade an enrolled canary

1. In **Canaries**, select the existing canary and click **Upgrade agent → Copy command**. This uses the same installer as initial enrollment. The upgrade block contains the canary ID and a pinned installer digest. It needs no enrollment token. Generate a new block whenever the dashboard release changes.
2. Connect to the matching Linux server over SSH and paste the block into Bash. The dashboard does not initiate SSH connections or require SSH credentials. Plan for a brief interruption when the service restarts.
3. Verify `systemctl is-enabled canary.service` reports `enabled` and `systemctl is-active canary.service` reports `active`. After the next heartbeat, check the agent version and configuration in the dashboard. For startup errors, run `sudo journalctl -u canary.service -n 50`.

The installer verifies the binary digest, validates `/etc/canary/config.json` with the replacement binary, and checks the agent ID and dashboard address. It keeps the existing credentials, `/var/lib/canary` state and queued events. Re-running the current install command on that same installation also bypasses enrollment. A token-free upgrade command cannot create a new canary.

The upgrade replaces the binary and stock unit, reloads systemd and starts and enables the service, including previously stopped or disabled installations. An already current, enabled and running installation needs no restart. If activation fails, the installer attempts to restore the old files and service state. Systemd restarts the agent five seconds after an unexpected exit. An explicit `systemctl stop canary` still stops it; `sudo systemctl disable --now canary` also disables startup at boot.

Upgrades require a complete dashboard installation with the original service account and a recognized base unit. Keep local systemd changes in drop-ins (`sudo systemctl edit canary`). Review custom units, symlinks and partial installations manually. The replacement release must support `-expect-agent` and `-expect-origin`. Older agents can be upgraded directly to a release with those checks.

### Reviewing alerts

The dashboard refreshes every 15 seconds while visible and when you return to the tab. New open alerts in the latest 100 appear in a notification grouped by protocol and action. Select it to review individual alerts. Dismissing the notification leaves alerts open. For delivery while the dashboard is closed or during bursts exceeding that window, configure [alert destinations](#alert-destinations). Standalone agents can use [agent webhooks](standalone-configuration.md#alerts).

In **Alerts**, filter by action and acknowledgment status, or search by filename, hostname, share, endpoint or HTTP status. A file open records access, a read indicates content was sent, and a download means the agent sent the whole file. Previewing a document can also trigger a download. Blocked changes, transfer failures and requests for unknown paths each have separate alerts. See [alert actions](standalone-configuration.md#alert-actions).

The scheduled handler runs every minute; after two minutes without a heartbeat it adds a single offline alert. Pending tokens do not trigger outages. Alerts expire after 30 days. Monitor the dead-letter queue for undelivered events.

### Alert destinations

**Cloudflare.** `npm run deploy` initializes this automatically. For a manual deployment without an existing key, generate one with `openssl rand -hex 32`, store it in a password manager and paste the 64 hex characters into the prompt:

```sh
npx wrangler secret put ALERT_KEY -c wrangler.deploy.jsonc
```

Keep this secret across deployments. It protects all connection details, including recipients, webhook URLs and passwords, with AES-256-GCM. Losing or replacing it requires re-entering every connection. The dashboard works without the key but cannot configure or send notifications. Optionally set `ALERT_HOSTS` under `vars` in your deployment config to restrict outbound deliveries to comma-separated, exact DNS hostnames. Keep provider URLs and authentication headers out of logs.

**On premises.** The server initializes its own key. [Allow internal notification hosts](onprem.md#internal-notifications) before sending a test.

**Local preview.** The startup scripts create a private, ignored `.dev.vars` file containing a separate `ALERT_KEY` if the file does not already exist. For an existing file, add a unique key manually. Local delivery requires explicit host approval. For example, add the following line to `.dev.vars` and restart the preview:

```ini
ALERT_HOSTS=smtp.example.org,hooks.slack.com,alerts.example.org
```

Approve only trusted receivers. Anyone with access to the unauthenticated preview can manage destinations, send tests and route fleet data to any account on an approved host. Use disposable test credentials. The LAN launcher runs maintenance once per minute. With the loopback-only `npm run dev` server, deliveries run on incoming batches; trigger maintenance manually for offline alerts and idle retries with `curl -X POST -H 'X-Yellowbird: 1' http://127.0.0.1:8787/local/maintain`.

**Configure delivery.** Open **Destinations** and select a provider. Give it a unique name and choose **All alerts** or **Selected actions**. To test first, clear **Enable delivery**, save and click **Send test**. Verify receipt, then use **Edit** to enable delivery. You can create up to 12 destinations. Filters apply to new alerts from every enrolled canary. For example, send file downloads and blocked writes to the security team, and route offline alerts and port scans to the on-call service. **Port scan detected** includes reconnaissance preceded by a ping.

| Provider | Connection |
| --- | --- |
| Email (SMTP) | Server DNS hostname, TLS on port 465 or required STARTTLS on 587, username and password or app password (AUTH PLAIN or LOGIN), authorized sender and up to ten comma-separated recipients. Recipients appear together in the To header. |
| HTTPS webhook | HTTPS URL on port 443 and optional bearer token. Accept JSON or plain text POSTs according to the chosen format and return a 2xx status directly. Redirects are rejected. |
| Slack | Incoming webhook URL for the target channel. |
| Microsoft Teams | Workflow webhook URL that accepts an Adaptive Card message via POST. |
| Discord | Channel webhook URL. Automatic mentions are disabled. |
| PagerDuty | Events API v2 integration routing key for `events.pagerduty.com`. **Tests trigger real incidents.** Scans use critical severity, other events use warning. Resolve incidents in PagerDuty. |

By default, generic webhooks receive `event` (`yellowbird.alert` or `yellowbird.test`), `id`, `canary`, `location`, `summary`, `priority` and `alert`. The nested alert contains dashboard event fields including timestamps in milliseconds, source, destination and relevant file, scan or ICMP details. Default tests set `alert` to `null`. Deduplicate retries by the `Idempotency-Key` header, which matches the default format’s `id`. PagerDuty uses the same identifier as its deduplication key. Email and chat deliveries can group several alerts; long chat messages may abbreviate details.

Deliveries are queued with the first insertion of each matching alert, including centrally detected outages and network discovery. Changes to an existing discovery group do not send another notification. Delivery failures retry after approximately 1, 2, 4 and 8 minutes; the fifth failure stops retries. A provider may receive a duplicate if it accepted a message before the worker lost the response. **Destinations** shows the last success, recent error and queued and failed counts. Tests are sent immediately, once per ten seconds per destination, and update the same status. Acceptance confirms the receiver handled the request; verify downstream processing separately.

Pausing skips new alerts and holds existing queued deliveries. Filter edits affect future alerts. Replacing connection settings or deleting a destination clears its outstanding work; in-flight requests may finish. Deleting a canary or expiring an alert also removes associated delivery records. Only the control plane needs these credentials. Existing managed agents require no update.

#### Message templates and SIEM JSON

Open **Destinations → Edit → Alert format**. Existing destinations keep their default output. Select **Custom text** and type around `{{message}}` to keep the complete built-in message, or replace it with individual variables. **Insert variable** adds a field at the cursor. Change the sample alert to preview different events without sending anything.

```text
Security team: {{canary}} in {{location}} reported {{summary}}.
Source: {{source}} → {{destination}} over {{protocol}}
Investigate by {{delivery_id}}. See the on-call runbook for next steps.
```

Variables include `{{priority}}`, `{{action}}`, `{{agent_id}}`, `{{alert_id}}`, `{{occurred_at}}` and `{{received_at}}` (UTC). The picker also lists file, HTTP, scan and ICMP fields. Unavailable fields expand to empty text; an entirely blank result falls back to the default message. Templates are visible to other dashboard users. Saving a new template applies it to subsequent attempts, including queued alerts, without changing credentials.

Custom text uses plain text for email and generic webhooks, the native message format for chat, and the incident summary for PagerDuty. Email supports an optional subject template; using one sends a separate email for each alert. **Send test** uses an example file download for custom formats, marked `[TEST]` in text.

For an HTTPS webhook, choose **JSON alert (SIEM)** to receive one `application/json` POST per alert. The alert fields appear at the top level, including the original `id`, `agent_id`, `action`, `protocol`, `source`, `destination` and Unix millisecond timestamps. `scan` and `icmp` retain their structured values. Additional fields include `canary`, `location`, `summary`, `priority`, `event` and `delivery_id` (the `Idempotency-Key`). Filter out `event: yellowbird.test` for test deliveries. Leave the template empty for structured fields alone, or enter a template to include a JSON-escaped `message` string.

### Port scans

Choose a canary and check **Scan detection** for its last reported coverage. **TCP connections only** means that incomplete handshakes are invisible to the agent. **Not reported** indicates that the last heartbeat had no coverage information.

In **Alerts**, select **Port scan detected** to see high-priority summaries. Two distinct decoy ports contacted by one source on one destination IP within 10 seconds trigger a summary. Open it to review ports, services, duration and how many ports accepted connections. **Unconfirmed SYN probe** identifies an isolated attempt that did not result in an accepted connection within three seconds. See [TCP scan detection](standalone-configuration.md#tcp-scan-detection) for grouping and limitations.

### ICMP detection

In **Edit → Advanced**, use **Detect ICMP requests** to enable or disable monitoring across all local addresses. The default is on. Set the probe threshold and grouping window, or exclude specific trusted monitoring IPs. These settings survive a switch to Simple mode. Open the canary details to check actual IPv4 and IPv6 coverage after the next heartbeat.

- **Ping detected** groups echoes below the threshold. **ICMP probing detected** means at least three echo requests in ten seconds by default. **Unusual ICMP activity** covers IPv4 timestamp and address mask requests. Open a summary for its IPs, type, count and duration.
- **Reconnaissance detected** identifies a high-priority TCP scan preceded by a ping within one minute. These summaries also appear under **Port scan detected**.
- **Network discovery detected** groups echo summaries from the same source IP across two or more canaries within one minute, using the first request time of each summary. The dashboard shows the affected canaries, combined request count and time between first pings. A group lists up to 256 canaries. Keep agent clocks synchronized. Spoofed IPs, shared gateways and overlapping private networks can link unrelated requests.

See [ICMP detection](standalone-configuration.md#icmp-detection) for protocol scope, cooldown and webhook routing.

### Advanced service settings

**Add canary** and **Edit** start in **Simple** mode. Choose **Advanced** to set the shared decoy hostname and customize each enabled service. Switching modes preserves your changes. Review each enabled tab before saving. Removing a service and saving removes its configuration.

- **Decoy hostname** sets the shared identity. A **Hostname override** takes precedence for that service. Try `files-01.example.test` and use `{hostname}` in web page text or a greeting. This controls responses only. Configure DNS separately if clients need to resolve the name.
- **FTP and SMB**: choose Finance, IT operations or Supplier portal, or click **Add file**. Edit the relative path, modification date and text. A path such as `Reports/April.csv` creates the folder. Files are readable by anyone who can reach the service. Use fictional data. See [virtual files](standalone-configuration.md#virtual-files) for limits and client compatibility.
- **Alerts**: file and directory events include the configured virtual path when it still exists in the current revision. The dashboard omits unknown names and file contents from alerts.
- **HTTP and HTTPS**: customize the server header, page title, message and status. HTTPS can use a separate certificate hostname. SSH and FTP preview their greeting. MySQL and MS SQL advertise configurable versions; RDP can report a TLS or NLA requirement. These database and RDP exchanges have no hostname field.

When upgrading, apply D1 migrations through `0007_alert_templates.sql`, deploy the Worker, then upgrade the Linux agents. For SYN and ICMP monitoring, check the [service capabilities](../packaging/systemd/canary.service), run `sudo systemctl daemon-reload` after unit changes and restart `canary`. Regenerate pending installation commands after the installer changes. An older Worker rejects batches containing unfamiliar actions. Upgrade agents before changing ICMP defaults because older agents reject unfamiliar configuration fields. Check the reported revision and coverage after the next heartbeat.

## LAN preview

For a trusted lab, stop any running preview and run `npm run dev:lan -- <private-IPv4-address>` with a private IPv4 address assigned to the host. This starts the same sample workspace. Only the chosen interface and its subnet can reach the HTTPS listener on port 8787. Wrangler and its developer endpoints stay on loopback. Use the production Access setup for a shared deployment.

Open the printed HTTPS URL. Anyone on the subnet can view and change the preview, including creating or deleting agents, without signing in. OpenSSL generates a self-signed certificate valid for 30 days. Compare its SHA-256 fingerprint with the terminal output. The certificate is at `.wrangler/lan/<private-IPv4-address>/cert.pem`. Keep `key.pem` private.

The installer and binaries are available to the subnet. Enrollment and agent requests still require bearer tokens. To test enrollment, the Linux host must trust the preview's `cert.pem` for both curl and the service. Use an isolated test host or the deployed HTTPS endpoint. Do not disable TLS verification.

## Local verification

`npm run dev` builds assets, populates local R2, migrates a local D1 and runs a separate developer entry point on loopback. Only that entry point seeds example data. Re-run `npm run release` after Go changes. Use `npx playwright install chromium` and `npm run test:ui` for browser tests.

To test real agent enrollment without changing the host, first populate local state as above. Stop the HTTP preview before starting the HTTPS preview; two instances sharing local D1 state can lock the database. Start with a test certificate:

```sh
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
  -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' -days 1
npx wrangler dev --local -c wrangler.local.jsonc --port 8887 --local-protocol https \
  --https-key-path "$tmp/key.pem" --https-cert-path "$tmp/cert.pem"
```

From another terminal run `python3 tests/enrollment.py /path/to/cert.pem`. It downloads the local release, checks the installer and digest, enrolls, starts the Go agent with temporary state, changes a live HTTP banner and acknowledges an alert. It does not run privileged systemd installation steps.
