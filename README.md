# Canary

Canary is a Linux-first deception agent for detecting unexpected access to services that should never receive legitimate traffic. The agent is a single Go binary, runs standalone, and can connect to either an on-premises or cloud-hosted orchestrator.

This repository currently contains the first agent vertical slice. It is suitable for development and controlled lab evaluation, not yet a production release.

## Current capabilities

- HTTP and HTTPS decoys with bounded request capture
- FTP, SSH, MySQL, Microsoft SQL Server, SMB, and RDP protocol handshakes
- JSON alerts written to a durable disk spool before delivery
- At-least-once batched alert delivery with event IDs for server-side deduplication
- Authenticated HTTPS control-plane connection, optional private CA, and optional mTLS
- Heartbeats and validated remote service configuration with last-known-good persistence
- Standalone mode when no orchestrator URL is configured
- Filtered console, JSONL file, and durable HTTPS webhook alerts for standalone deployments
- Graceful shutdown and a hardened systemd unit

The non-HTTP decoys currently emulate enough of each protocol to be identified by common clients and scanners; they are not complete server implementations. Deeper state machines and protocol conformance tests are planned.

## Build and run

Go 1.22 or newer is required.

```sh
make check
make build
./bin/canary -config configs/canary.example.json
```

Validate without starting listeners:

```sh
./bin/canary -config configs/canary.example.json -validate
```

The example uses mostly unprivileged ports. Production ports below 1024 should use the included systemd capability rather than running the agent as root.

## Configuration

Configuration is strict JSON: unknown fields, duplicate IDs/listen addresses, unsupported protocols, malformed durations, and non-HTTPS orchestrator URLs are rejected. The local file is the bootstrap trust boundary. An orchestrator can remotely change services and capture limits, but cannot replace the agent identity, control-plane URL, credentials, trust roots, or local data directory.

Payload samples are base64 encoded and limited to 512 bytes by default (maximum 4096). Concurrent connections default to 256 across all decoys, and the durable spool defaults to 10,000 events to prevent unbounded growth during an outage. Set these limits according to local capacity, privacy, and retention policy. Authentication attempts may contain sensitive data.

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

Set `enabled` to `false` to prevent the listener from opening. Service definitions support custom addresses, banners, HTTPS certificates, and metadata labels. Standalone changes currently take effect after restarting the agent.

### Alert customization

Standalone alerts can be sent simultaneously to structured console logs, an append-only file, and multiple durable HTTPS webhooks. Each destination can be enabled independently and filtered by service ID or protocol.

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
      "template": "{{ index .Variables \"organization\" }} ALERT: {{ upper .Protocol }} access from {{ .RemoteIP }}"
    },
    "file": {
      "enabled": true,
      "path": "/var/lib/canary/alerts.jsonl",
      "template": "{\"time\":{{ json .OccurredAt }},\"source\":{{ quote .RemoteIP }},\"service\":{{ quote .ServiceID }}}"
    },
    "webhooks": [{
      "id": "soc",
      "enabled": true,
      "url": "https://soc.example.net/hooks/canary",
      "headers": {"X-Canary-Agent": "{{ .AgentID }}"},
      "content_type": "application/json",
      "body_template": "{\"title\":{{ quote (printf \"Canary alert on %s\" .ServiceID) }},\"source_ip\":{{ quote .RemoteIP }}}"
    }]
  }
}
```

Templates expose `.ID`, `.AgentID`, `.ServiceID`, `.Protocol`, `.OccurredAt`, `.RemoteAddr`, `.RemoteIP`, `.RemotePort`, `.LocalAddr`, `.Action`, `.Payload`, `.Metadata`, and user-defined `.Variables`. Helpers include `json`, `quote`, `upper`, `lower`, `join`, and `default`, along with standard template operations such as `printf`, `if`, `with`, and `index`.

Invalid syntax and unknown variables are rejected by `-validate`. Templates cannot execute commands or access files or environment variables. Webhook events remain in per-destination disk queues until the endpoint returns a successful `2xx` response.

See [standalone configuration](docs/standalone-configuration.md), [the architecture](docs/architecture.md), [control-plane API](docs/control-plane-api.md), and [security policy](SECURITY.md).

## Project status

The immediate roadmap is protocol conformance, enrollment and credential rotation, an on-prem orchestrator, a Cloudflare-native orchestrator, signed releases/updates, packaging, observability, and adversarial testing. The control-plane API is deliberately independent of its implementation so both orchestrators can coexist.

## License

Apache-2.0. See `LICENSE`.
