<p align="center">
  <img src="web/public/yellowbird.svg" width="96" height="88" alt="Yellowbird logo">
</p>
<h1 align="center">Yellowbird</h1>

Yellowbird detects unexpected access to decoy services on Linux. Run the single Go binary on its own or manage a fleet of agents from the Yellowbird dashboard.

## Deploy to Cloudflare

Use a Git checkout with Node.js 24 LTS, npm and Go 1.22+. Choose two unused hostnames on a Cloudflare zone. In **Zero Trust → Access → Applications**, protect the **entire console hostname** with a self-hosted application. Allow only your administrators and require MFA. Leave the agent hostname outside Access.

```sh
npm ci
npx wrangler login
npm run deploy
```

Enter the two hostnames, Zero Trust team name and application AUD when prompted. The command builds both Linux agents, provisions D1 and Queues, applies migrations, deploys the Worker and creates the alert encryption key. Back up the key file it prints. Run `npm run deploy` again for updates, or `npm run deploy:check` for a local dry run. [Deployment and verification guide](docs/dashboard.md).

## Self-host on a closed network

Build one Docker image on a connected machine with the same CPU architecture as your server:

```sh
npm ci
npm run build:onprem
docker build -t yellowbird:local dist/onprem
```

The image includes the dashboard, API, SQLite migrations and Linux agents for AMD64 and ARM64. [Transfer and run it offline](docs/onprem.md) with internal DNS, a trusted TLS certificate and a local administrator password. The running system needs no Cloudflare account or internet connection.

## Local preview

With Node.js 24, npm, Git and Go installed, start an isolated preview:

```sh
npm ci
npm run dev
```

Visit `http://127.0.0.1:8787`. The local preview includes sample agents and alert history. Keep this unauthenticated preview on loopback. The production dashboard starts empty.

To share the preview on a trusted LAN, stop `npm run dev` and run `npm run dev:lan -- <private-IPv4-address>` using the host's LAN address. This requires OpenSSL. Open `https://<private-IPv4-address>:8787` from the same subnet. Anyone on that subnet can administer the preview without signing in. See [LAN preview](docs/dashboard.md#lan-preview) for details.

## Manage agents

On the deployed dashboard, click **Add canary**, choose a name, location, interface and unused service ports, and select **Create canary**. Copy the generated Bash block onto the target Linux host within 15 minutes. Verify that the Yellowbird agent is online **and** its configuration has synced.

Choose [Advanced](docs/dashboard.md#advanced-service-settings) to set a decoy hostname, override it per service, customize web and protocol responses, or populate read-only FTP and SMB shares with fictional files. Returning to Simple mode keeps these settings.

For an existing agent, choose **Canaries → select the canary → Upgrade agent**. Paste the command into Bash on that server over SSH. The [in-place upgrade](docs/dashboard.md#upgrade-an-enrolled-canary) keeps the current identity, configuration and queued events. Installation and upgrades start `canary.service` and enable it at boot.

Use **Destinations** to route fleet alerts to SMTP email, HTTPS webhooks, Slack, Microsoft Teams, Discord or PagerDuty. Choose which actions to send, [customize the message or send SIEM JSON](docs/dashboard.md#message-templates-and-siem-json), test the connection and monitor delivery. See [alert destinations](docs/dashboard.md#alert-destinations) for setup.

## Current capabilities

- HTTP and HTTPS decoys with bounded request capture
- Optional read-only FTP and SMB2 guest shares with virtual files, folders and access alerts
- Custom web pages, generated HTTPS certificate names, SSH greetings, database versions and RDP negotiation responses
- [High-priority TCP scan alerts](docs/standalone-configuration.md#tcp-scan-detection) across enabled decoys, with Linux SYN monitoring and automatic connection-only fallback
- [Passive ICMP detection](docs/dashboard.md#icmp-detection) for IPv4 and IPv6 pings, repeated probes, unusual requests, discovery across canaries and pings followed by port scans
- Separate disk queues for managed event uploads and each HTTPS webhook
- At-least-once batched alert delivery with event IDs for server-side deduplication
- Authenticated HTTPS control-plane connection, optional private CA, and optional mTLS
- Heartbeats and validated remote service configuration with last-known-good persistence
- Standalone mode when no orchestrator URL is configured
- Filtered console, JSONL file, and durable HTTPS webhook alerts for standalone deployments
- Graceful shutdown and a hardened systemd unit

By default TCP decoys return short greetings or negotiation responses. Adding [virtual files](docs/standalone-configuration.md#virtual-files) enables anonymous FTP or a guest SMB2 share. Use fictional content only. HTTP and HTTPS also report connections that close before a request, including unsuccessful TLS handshakes.

## Build and run

Use a supported Go release (minimum language version 1.22). `make check` uses the race detector and needs a C compiler. `make build` produces a static binary with the Git revision in `-version` and in heartbeats.

```sh
make check
make build
./bin/canary -config configs/canary.example.json
```

Validate without starting listeners:

```sh
./bin/canary -config configs/canary.example.json -validate
```

The example binds all eight decoys to **loopback only**, with payload capture disabled. From another terminal, run `curl http://127.0.0.1:8080/check` and inspect `data/alerts.jsonl`. Set each `listen` address to the intended network interface for deployment.

The [systemd unit](packaging/systemd/canary.service) expects a dedicated `canary` user/group, `/usr/local/bin/canary` and `/etc/canary/config.json`. Set `agent.data_dir` to `/var/lib/canary`. The unit creates that directory with mode `0700` and grants low-port binding and raw socket capabilities. Remove `CAP_NET_RAW` from both capability lines if you only need accepted-connection correlation. Protect configuration and key files from other users.

### Upgrading from the initial agent

- Drain the old managed and webhook queues first if possible. Legacy `events/`, `alert-webhooks/` and `configuration.remote.json` under `data_dir` lack destination information. They remain on disk for review and **are not automatically replayed or applied**. Managed agents start from the local bootstrap until the first successful poll.
- New managed state is scoped by agent ID and orchestrator URL under `managed/`. Webhook queues are scoped by webhook ID and URL under `webhooks/`. Changing these values leaves the old queue in place. Use a dedicated data directory per agent.
- Managed mode requires a bearer token or a client certificate/key pair. Remote configuration must include `services`; send `[]` to turn off all services. Local capture and connection settings are ceilings. See the [API contract](docs/control-plane-api.md).
- Standalone mode writes to configured alert destinations only. Enable `alerts.file` for a local history. The agent no longer accumulates a second queue with no consumer.

## Configuration

Configuration is strict JSON: unknown fields, duplicate IDs or active addresses, invalid numeric ports, unsupported protocols, malformed durations and non-HTTPS endpoints are rejected. `-validate` also checks configured local TLS files for enabled services and the orchestrator, without binding ports. The local file controls identity, credentials, trust roots, alert destinations and storage.

`capture_bytes: 0` disables body and TCP payload retention. Omitting the field keeps the original 512-byte default (maximum 4096). Samples are base64 encoded. HTTP paths exclude query strings; paths, hosts, user agents and addresses may still contain sensitive data. The default connection limit is 256 across decoys. Each delivery queue accepts 10,000 pending events by default; a full queue logs and drops new entries for that destination. Configure external retention for alert files and quarantined events.

### Standalone services

Leave `orchestrator.url` empty for standalone operation. Every service has an explicit `enabled` switch and can retain its settings while disabled:

```json
{
  "id": "shell",
  "enabled": true,
  "type": "ssh",
  "listen": "0.0.0.0:2222",
  "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu",
  "metadata": {
    "site": "head-office",
    "asset_role": "jump-host"
  }
}
```

Set `enabled` to `false` to prevent the listener from opening. All services support addresses and metadata labels. HTTP(S), SSH and FTP support text banners. HTTPS accepts a local certificate/key pair or generates an in-memory self-signed certificate. Restart the standalone agent after editing.

### Alert customization

Alerts distinguish file opens, reads, completed downloads, metadata checks and blocked changes. See [alert actions](docs/standalone-configuration.md#alert-actions) for transfer semantics and the full list. Console logs, append-only files and durable HTTPS webhooks can each filter by service ID, protocol and action. An empty filter delivers every action.

Templates control the exact wording and content for each destination, including webhook headers and bodies:

```json
{
  "alerts": {
    "variables": {
      "organization": "Example Corporation",
      "environment": "production"
    },
    "console": {
      "enabled": true,
      "template": "{{ index .Variables \"organization\" }}: {{ upper .Protocol }} {{ .ActionLabel }}{{ with .DecoyPath }} {{ . }}{{ end }} from {{ .RemoteIP }}"
    },
    "file": {
      "enabled": true,
      "path": "/var/lib/canary/alerts.jsonl",
      "template": "{{ json . }}"
    },
    "webhooks": [{
      "id": "soc",
      "enabled": true,
      "url": "https://soc.example.net/hooks/yellowbird",
      "headers": {"X-Yellowbird-Agent": "{{ .AgentID }}"},
      "content_type": "application/json",
      "body_template": "{\"title\":{{ quote (printf \"%s on %s\" .ActionLabel .ServiceID) }},\"event_id\":{{ quote .ID }},\"source_ip\":{{ quote .RemoteIP }},\"path\":{{ quote .DecoyPath }}}"
    }]
  }
}
```

Templates expose `.ID`, `.AgentID`, `.ServiceID`, `.Protocol`, `.OccurredAt`, `.RemoteAddr`, `.RemoteIP`, `.RemotePort`, `.LocalAddr`, `.Action`, `.Payload`, `.Metadata`, and user-defined `.Variables`. Helpers include `json`, `quote`, `upper`, `lower`, `join`, and `default`, along with standard template operations such as `printf`, `if`, `with`, and `index`.

`-validate` parses templates and renders a sample event. Conditional branches can still fail for real events. Templates have no command, file or environment helpers. Webhook delivery requires a direct `2xx` acknowledgment. See the [standalone guide](docs/standalone-configuration.md) for retry and quarantine behavior.

See [standalone configuration](docs/standalone-configuration.md), [the architecture](docs/architecture.md), [control-plane API](docs/control-plane-api.md), and [security policy](SECURITY.md).

## License

Apache-2.0. See `LICENSE`.
