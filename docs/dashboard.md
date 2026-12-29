# Dashboard deployment

One deployment manages one fleet. All users allowed into the console have administrator privileges. Use two distinct hostnames on a zone you control.

## Protect the console first

1. In Zero Trust, create a **self-hosted Access application** covering the entire `console.example.com` host, including assets and `/api/*`. Allow only the intended administrator group. Require MFA at your identity provider. Do not configure a bypass policy.
2. Copy the application's **AUD** and team issuer (`https://your-team.cloudflareaccess.com`). The Worker verifies the signed Access assertion, issuer, audience and expiry. An email header alone will not authorize a request.
3. Use `agents.example.com` for machines. Keep it outside the Access login application, including any wildcard policies. It exposes only `GET /install.sh`, release downloads, `POST /v1/enroll` and the authenticated [agent API](control-plane-api.md). Add rate limits for failed enrollment and agent traffic at the zone. Exclude bearer headers from logging. Keep `workers_dev` and preview URLs disabled.

## Provision and deploy

Use Node 24, npm, Go and a Wrangler login with access to the target account. All commands run from the repository root. `wrangler.local.jsonc` is strictly for loopback development.

```sh
npm ci
npx wrangler login
cp wrangler.jsonc wrangler.deploy.jsonc
npx wrangler d1 create yellowbird
npx wrangler queues create yellowbird-events
npx wrangler queues create yellowbird-dead
npx wrangler r2 bucket create yellowbird-releases
```

Edit the ignored `wrangler.deploy.jsonc`: replace both custom domains and their matching `ADMIN_HOST` and `AGENT_HOST` values, the D1 database ID, `ACCESS_ISSUER` and `ACCESS_AUD`. Keep `run_worker_first` enabled so even dashboard assets go through authorization. Configure the account ID explicitly if you have several accounts.

```sh
npm run release
npm run build
npm run check
npm test
npx wrangler d1 migrations apply DB --remote -c wrangler.deploy.jsonc
for arch in amd64 arm64; do
  digest=$(node -p "require('./dist/release.json')['$arch']")
  npx wrangler r2 object put "yellowbird-releases/agents/$digest" --remote \
    --file "dist/agents/canary-linux-$arch" -c wrangler.deploy.jsonc
done
npx wrangler deploy -c wrangler.deploy.jsonc
```

Build from reviewed sources. The Worker embeds SHA-256 digests of the binaries. The console pins the script digest in each command. Update the binaries and deploy the matching Worker together. Regenerate pending commands if the installer changes. These integrity checks rely on trust in the deployment and do not implement signed automatic updates.

Confirm the console requires login, the agent hostname denies `/api/dashboard`, and `https://agents.example.com/install.sh` returns Bash without an Access redirect. Test both CPU downloads before enrollment.

## Operator workflow

Use a dedicated, fresh Linux x86_64 or ARM64 host running systemd. Install Bash, sudo, curl, CA certificates, coreutils, getent and useradd. The generated command refuses to overwrite existing Canary files or users. It creates an unprivileged service account, writes a root-owned configuration accessible to the service group, installs the unit, and enables it at boot. The token can remain in shell history or clipboard history; use a private terminal and clear it after enrollment.

In **Canaries**, choose a row to inspect status, issue a new token for a pending installation, edit service bindings or remove the canary. Pending tokens expire after 15 minutes. Tokens and agent credentials are stored as hashes. An interrupted installation after exchange needs a new canary registration; inspect any partially installed files before retrying.

Polling and heartbeats run every 30 seconds. If the reported revision remains pending, check `journalctl -u canary` for port conflicts or an invalid local address. Removing a canary deletes its alert history and revokes the credential; also run `sudo systemctl disable --now canary` on that host. The agent continues working offline with its last known configuration.

The dashboard refreshes every 15 seconds and lists the latest 100 alerts. The scheduled handler runs every minute; after two minutes without a heartbeat it adds a single offline alert. Pending tokens do not trigger outages. Alerts expire after 30 days. Monitor the dead-letter queue for undelivered events. External notification delivery from the dashboard and fine-grained admin roles are future work.

## Local verification

`npm run dev` builds assets, populates local R2, migrates a local D1 and runs a separate developer entry point on loopback. Only that entry point seeds example data. Re-run `npm run release` after Go changes. Use `npx playwright install chromium` and `npm run test:ui` for browser tests.

To test real agent enrollment without changing the host, first populate local state as above, then start the local preview with a trusted test certificate:

```sh
tmp=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
  -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' -days 1
npx wrangler dev --local -c wrangler.local.jsonc --port 8887 --local-protocol https \
  --https-key-path "$tmp/key.pem" --https-cert-path "$tmp/cert.pem"
```

From another terminal run `python3 tests/enrollment.py /path/to/cert.pem`. It downloads the local release, checks the installer and digest, enrolls, starts the Go agent with temporary state, changes a live HTTP banner and acknowledges an alert. It does not run privileged systemd installation steps.
