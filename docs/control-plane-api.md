# Control-Plane API v1

All endpoints require TLS. Agents authenticate with `Authorization: Bearer <token>`, mTLS, or both. Servers must authorize the credential for the agent ID in the path. Use an HTTPS base URL without embedded credentials, query or fragment. The agent does not follow redirects.

## Enrollment

`POST /v1/enroll` on the agent hostname, with `Authorization: Bearer <one-time-token>` and an empty body, returns the agent bootstrap JSON. The bundled Worker requires bearer authentication. It atomically consumes a 15-minute enrollment token and issues a separate credential restricted to that agent. The credential is returned only once. The dashboard never receives it. A new pending token invalidates the preceding token.

## Upload events

`POST /v1/agents/{agent_id}/events`

The request is a JSON array of up to 100 events. A `2xx` response acknowledges the entire batch. Servers must deduplicate on the globally unique event `id`; agents retry unacknowledged batches.

The Worker accepts a maximum of 8 MiB and responds `202` after enqueueing. It retains the event ID, agent ID, protocol, action, endpoints and timestamps. For FTP and SMB `directory_list` and `file_read` events, the Worker matches `metadata.decoy_path` against configured virtual files. It stores only the matching virtual path and omits paths from retired configurations. The queue consumer deduplicates by agent and event ID. The dashboard's bootstrap disables payload capture.

## Heartbeat

`POST /v1/agents/{agent_id}/heartbeat`

Includes agent version, OS, architecture, active service count, configuration revision, and send time. The server records its own receive time for reachability decisions and must not rely on the agent clock alone.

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

An ETag is accepted only after validation, socket preparation and persistence succeed. Failed changes leave the running configuration and previous ETag intact. Repeating an unchanged configuration does not restart listeners. Heartbeats report the active revision and enabled service count. Use a new revision for every change.
