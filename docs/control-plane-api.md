# Control-Plane API v1

All endpoints require TLS. Agents authenticate with `Authorization: Bearer <token>`, mTLS, or both. Servers must authorize the credential for the agent ID in the path. Use an HTTPS base URL without embedded credentials, query or fragment. The agent does not follow redirects.

## Enrollment

`POST /v1/enroll` on the agent hostname, with `Authorization: Bearer <one-time-token>` and an empty body, returns the agent bootstrap JSON. The bundled Worker requires bearer authentication. It atomically consumes a 15-minute enrollment token and issues a separate credential restricted to that agent. The credential is returned only once. The dashboard never receives it. A new pending token invalidates the preceding token.

## Upload events

`POST /v1/agents/{agent_id}/events`

The request is a JSON array of up to 100 events. A `2xx` response acknowledges the entire batch. Servers must deduplicate on the globally unique event `id`; agents retry unacknowledged batches.

The Worker accepts a maximum of 8 MiB and responds `202` after enqueueing. It checks every [action and protocol pair](../internal/events/actions.json) before enqueueing the batch. Deploy the Worker and its database migrations before upgrading agents. The queue consumer deduplicates by agent and event ID. Opening, reading and downloading one file are distinct events with separate IDs.

Alongside the event ID, agent ID, protocol, action, endpoints and timestamps, the Worker projects these optional fields from `metadata`:

- `decoy_hostname`, `decoy_share` (stored as `share_name`) and `decoy_path` must match the current service configuration. A delayed event with an obsolete name still creates an alert without that name.
- `file_size` is the size in bytes of a recognized virtual file. See [transfer semantics](standalone-configuration.md#alert-actions).
- For `http_request`, `method` and `status` become `http_method` and `http_status` for standard HTTP methods and supported page status codes.
- `port_scan` uses `service: "tcp"`, source and destination IPs without port suffixes, and high priority. `metadata.scan_ports` and `metadata.scan_services` are parallel comma-separated strings for 2–64 distinct TCP ports and supported service protocols. `scan_duration_ms` (0–10000) and `scan_connected` (number of ports with accepted connections) are decimal strings. The Worker projects these into `scan: {targets: [{port, protocol}], duration_ms, connected}`. `tcp` is an alert protocol only. `syn_probe` uses the individual decoy's protocol and normal endpoints.

- A scan preceded by an echo from the same source to the same destination includes `ping_before_scan_ms` (0–60000). This stays a single `port_scan` event.
- `ping`, `icmp_probe` and `icmp_unusual` use `service: "icmp"` and IPs without ports. `icmp_type` (8, 13, 17 or 128), `icmp_count` (1–1000000000) and `icmp_duration_ms` (0–60000) are decimal strings projected to `icmp: {type, count, duration_ms}`. `occurred_at` is the first request. Only the managed backend generates `network_discovery` alerts; their `icmp.agents` lists the affected IDs and duration measures the spread between first pings.

The Worker discards other metadata and payloads before enqueueing. The dashboard's bootstrap disables payload capture.

## Heartbeat

`POST /v1/agents/{agent_id}/heartbeat`

Includes agent version, OS, architecture, active service count, configuration revision, and send time. The server records its own receive time for reachability decisions and must not rely on the agent clock alone.

`scan_coverage` reports accepted connections only (`connect`), plus SYN monitoring for both families (`syn`), IPv4 only (`syn4`) or IPv6 only (`syn6`). Missing or unrecognized values appear as unknown.

`icmp_coverage` reports `dual`, `ipv4`, `ipv6`, `disabled` or `unavailable`. A managed agent waits for its first validated configuration before starting ICMP monitoring.

## Configuration

`GET /v1/agents/{agent_id}/configuration`

The agent sends `If-None-Match` when an ETag is known. Return `304` when unchanged or `200` with:

```json
{
  "version": 1,
  "revision": "01J5EXAMPLE",
  "capture_bytes": 512,
  "max_connections": 256,
  "services": [
    {"id": "shell", "type": "ssh", "listen": "0.0.0.0:22"}
  ]
}
```

The response must contain one JSON document of at most 1 MiB. Revisions are opaque. `services` is a required replacement array; an explicit `[]` disables all listeners. Omitted limits revert to bootstrap values. `capture_bytes` and `max_connections` can be lowered up to the local ceilings; `capture_bytes: 0` disables payload retention. Remote services cannot specify local certificate or key paths. Remote HTTPS listeners use generated certificates.

The same [service settings](standalone-configuration.md#services) apply to remote configurations, subject to the restrictions above. The dashboard resolves the shared decoy hostname and any service override into each supported listener's `hostname` property.

The optional [ICMP policy](standalone-configuration.md#icmp-detection) uses the same top-level `icmp` object as standalone mode. Local exclusions are additive, with 64 addresses total. A locally disabled monitor stays disabled. Omitted settings inherit bootstrap values.

An ETag is accepted only after validation, socket preparation and persistence succeed. Failed changes leave the running configuration and previous ETag intact. Repeating an unchanged configuration does not restart listeners. Heartbeats report the active revision and enabled service count. Use a new revision for every change.
