# Control-Plane API v1

All endpoints require TLS. Agents authenticate with `Authorization: Bearer <token>`, mTLS, or both. Servers must authorize the credential for the agent ID in the path.

## Upload events

`POST /v1/agents/{agent_id}/events`

The request is a JSON array of up to 100 events. A `2xx` response acknowledges the entire batch. Servers must deduplicate on the globally unique event `id`; agents retry unacknowledged batches.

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

The body limit is 1 MiB. Revisions are opaque. The agent validates the complete document and retains its last known good configuration when an update fails.
