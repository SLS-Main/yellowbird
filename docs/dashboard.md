# Dashboard deployment

One deployment manages one fleet. All users allowed into the console have administrator privileges. Use two distinct hostnames on a zone you control.

## Protect the console first

1. In Zero Trust, create a **self-hosted Access application** covering the entire `console.example.com` host, including assets and `/api/*`. Allow only the intended administrator group. Require MFA at your identity provider. Do not configure a bypass policy.
2. Copy the application's **AUD** and team issuer (`https://your-team.cloudflareaccess.com`). The Worker verifies the signed Access assertion, issuer, audience and expiry. An email header alone will not authorize a request.
3. Use `agents.example.com` for machines. Keep it outside the Access login application, including any wildcard policies. It exposes only `GET /install.sh`, release downloads, `POST /v1/enroll` and the authenticated [agent API](control-plane-api.md). Add rate limits for failed enrollment and agent traffic at the zone. Exclude bearer headers from logging. Keep `workers_dev` and preview URLs disabled.

## Provision and deploy

Use Node 24, npm and a Wrangler login with access to the target account. All commands run from the repository root. `wrangler.local.jsonc` is strictly for loopback development. Choose either a pinned GitHub release or private R2 storage for binary distribution. Both use the same dashboard command and one-time enrollment exchange.

```sh
npm ci
npx wrangler login
cp wrangler.jsonc wrangler.deploy.jsonc
npx wrangler d1 create yellowbird
npx wrangler queues create yellowbird-events
npx wrangler queues create yellowbird-dead
```

Edit the ignored `wrangler.deploy.jsonc`: replace both custom domains and their matching `ADMIN_HOST` and `AGENT_HOST` values, the D1 database ID, `ACCESS_ISSUER` and `ACCESS_AUD`. Keep `run_worker_first` enabled so even dashboard assets go through authorization. Configure the account ID explicitly if you have several accounts.

### Option A: published Linux release

Once a version is available on [GitHub Releases](https://github.com/SLS-Main/yellowbird/releases), remove `r2_buckets` from `wrangler.deploy.jsonc` and build with its exact tag, for example:

```sh
YELLOWBIRD_RELEASE=agent-v1.2.3 npm run build
```

The build fetches that tag's `release.json`. Linux hosts download the matching architecture from GitHub and verify it against the pinned digest before enrollment. Only the public binary request follows HTTPS redirects. Tokens never go to GitHub. The build fails if the tag or manifest is invalid. Set `YELLOWBIRD_RELEASE` on each production build.

Maintainers: pushing a reviewed `agent-vX.Y.Z` tag triggers `.github/workflows/agent-release.yml` to test and publish both Linux binaries and `release.json`. Protect the tag pattern and enable immutable releases. No tag is published by ordinary pushes to `main`.

### Option B: all-Cloudflare with private R2

Use this option before the first public release or for private builds. Install Go, keep `r2_buckets` in the deployment configuration and run:

```sh
npx wrangler r2 bucket create yellowbird-releases
npm run release
npm run build
for arch in amd64 arm64; do
  digest=$(node -p "require('./dist/release.json')['$arch']")
  npx wrangler r2 object put "yellowbird-releases/agents/$digest" --remote \
    --file "dist/agents/canary-linux-$arch" -c wrangler.deploy.jsonc
done
```

### Deploy either build

```sh
npm run check
npm test
npx wrangler d1 migrations apply DB --remote -c wrangler.deploy.jsonc
npx wrangler deploy -c wrangler.deploy.jsonc
```

Build from reviewed sources. The Worker embeds SHA-256 digests of the binaries. The console pins the script digest in each command. Update the binaries and deploy the matching Worker together. Regenerate pending commands if the installer changes. These integrity checks rely on trust in the deployment and do not implement signed automatic updates.

Confirm the console requires login, the agent hostname denies `/api/dashboard`, and `https://agents.example.com/install.sh` returns Bash without an Access redirect. Test both CPU downloads before enrollment.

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

The dashboard refreshes every 15 seconds while visible and when you return to the tab. New open alerts in the latest 100 appear in a notification grouped by protocol and action. Select it to review individual alerts. Dismissing the notification leaves alerts open. For delivery while the dashboard is closed or during bursts exceeding that window, configure [agent webhooks](standalone-configuration.md#alerts).

In **Alerts**, filter by action and acknowledgment status, or search by filename, hostname, share, endpoint or HTTP status. A file open records access, a read indicates content was sent, and a download means the agent sent the whole file. Previewing a document can also trigger a download. Blocked changes, transfer failures and requests for unknown paths each have separate alerts. See [alert actions](standalone-configuration.md#alert-actions).

The scheduled handler runs every minute; after two minutes without a heartbeat it adds a single offline alert. Pending tokens do not trigger outages. Alerts expire after 30 days. Monitor the dead-letter queue for undelivered events.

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

When upgrading, apply D1 migrations through `0005_icmp.sql`, deploy the Worker, then upgrade the Linux agents. For SYN and ICMP monitoring, check the [service capabilities](../packaging/systemd/canary.service), run `sudo systemctl daemon-reload` after unit changes and restart `canary`. Regenerate pending installation commands after the installer changes. An older Worker rejects batches containing unfamiliar actions. Upgrade agents before changing ICMP defaults because older agents reject unfamiliar configuration fields. Check the reported revision and coverage after the next heartbeat.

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
