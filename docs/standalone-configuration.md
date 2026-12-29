# Standalone Configuration

Standalone mode is selected by leaving `orchestrator.url` empty. All service and alert settings are then read from the local JSON configuration supplied with `-config`. Cached remote settings are ignored. Set `agent.capture_bytes` to `0` for metadata-only alerts. HTTP metadata omits URL query strings.

## Services

Every service has an explicit `enabled` switch. It defaults to `true` for compatibility, but specifying it is recommended:

```json
{
  "id": "shell",
  "enabled": true,
  "type": "ssh",
  "listen": "0.0.0.0:2222",
  "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
  "metadata": {
    "site": "head-office",
    "asset_role": "jump-host"
  }
}
```

- Set `enabled` to `false` to retain a service definition without opening its port.
- `listen` controls the interface and port. Use a specific canary interface instead of `0.0.0.0` when isolation requires it.
- `banner` sets the HTTP(S) Server header or the SSH/FTP greeting. The agent adds the required line ending to SSH/FTP greetings.
- `certificate` and `private_key` select a PEM certificate for HTTPS. If omitted, HTTPS generates a temporary self-signed certificate on startup.
- `metadata` adds operator-defined labels to every event from the service.
- `hostname` is the fictional identity advertised by a service. FTP and SSH include it in their greeting. HTTP(S) returns `X-Served-By` and HTTPS uses it on the generated certificate unless `tls_name` overrides it. Use `{hostname}` to place it in banners or web page text. An SMB2 guest share derives its server identifier and volume label from the hostname and includes it in network physical name responses. These settings do not change the Linux hostname, network bindings or DNS.
- HTTP(S) accepts `page`, for example `{"title":"Service unavailable","message":"Scheduled maintenance until 06:00 UTC.","status":503}`. Text is HTML escaped. Allowed statuses: 200, 403, 404, 503. Titles are limited to 160 bytes and messages to 4096 bytes. Use `tls_name` for the hostname on a generated HTTPS certificate.
- `server_version` sets the version in MySQL greetings (e.g. `8.4.2`) or MS SQL PRELOGIN responses (e.g. `16.0.1000`). RDP `rdp_security` values `tls` and `nla` return the corresponding security requirement during negotiation. These services stop after the initial exchange.

Run `canary -config /etc/canary/config.json -validate` after editing. Configuration changes currently require a service restart in standalone mode; orchestrated agents apply validated service changes remotely.

### Virtual files

```json
{
  "id": "reports",
  "type": "smb",
  "listen": "127.0.0.1:4450",
  "share": "Reports",
  "files": [
    {"path": "Readme.txt", "content": "Monthly reports are filed by region.\n"},
    {"path": "West/April.csv", "content": "team,orders\nRetail,128\n", "modified": "2026-05-01"}
  ]
}
```

Use `type: "ftp"` with a separate port and omit `share` for anonymous FTP. An empty file list restores the original handshake-only behavior. FTP clients use `anonymous` or `ftp` and passive mode. Data transfers require an ephemeral TCP port on the same interface and a matching client IP. SMB clients connect directly to the named share (default `Public`) using SMB 2.0.2 or 2.1 guest access. Clients requiring signed, authenticated sessions or SMB3 cannot browse these files. There is no share discovery service.

Each service supports 16 files of up to 4096 UTF-8 bytes each and 16 KiB total. Use relative paths up to 180 characters with up to three folders. Each name starts with an ASCII letter, digit or underscore, and allows spaces, dots, parentheses and hyphens internally (64 characters maximum). Names are case-insensitive. `modified` is an optional date from 1980 onward; the default is seven days before the listener starts.

Use fictional content only: anyone reaching the service can read it. Files come from the configuration and are served from memory. The decoys never resolve paths on the host, write uploads or use real accounts. In file mode, all events omit session payloads regardless of capture settings. Paths come from configured entries only. Unknown names, FTP commands and SMB session data are discarded.

### Alert actions

| Activity | Action keys |
| --- | --- |
| Connection or web request | `connection`, `http_request` |
| Multi-port TCP scan or isolated, unconfirmed SYN | `port_scan`, `syn_probe` |
| Ping, repeated echoes, timestamp or address mask request | `ping`, `icmp_probe`, `icmp_unusual` |
| Guest session, FTP login refusal, server information | `guest_login`, `login_denied`, `server_info` |
| SMB share access | `share_connect`, `share_denied` |
| Browsing and file details | `directory_open`, `directory_list`, `metadata_query` |
| File transfer | `file_open`, `file_read`, `file_download`, `transfer_failed` |
| Unknown path or denied access | `path_missing`, `access_denied` |
| Blocked modifications | `write_denied`, `delete_denied`, `rename_denied`, `mkdir_denied`, `attributes_denied` |

FTP and SMB with virtual files can generate several alerts for one interaction. `file_open` means the client opened an SMB file or requested a valid FTP file, even if the data connection subsequently fails. `file_read` records the first content bytes sent. `file_download` records a complete transfer. For SMB this requires every byte on one open handle, in any order; repeated reads of the same range count once. A preview can fetch the entire file. The agent cannot determine whether the client saved it. `file_size` is the configured byte length, including on partial reads.

HTTP(S) requests include `method` and `status` in metadata. Handshake-only listeners report connections. See the [action definitions](../internal/events/actions.json) for each protocol.

### TCP scan detection

The agent correlates contacts from one source IP to **two or more distinct enabled TCP decoy ports on one destination IP within 10 seconds**. It waits for two seconds without a new port, up to the end of the window, then issues a high-priority `port_scan` alert. Duration measures the interval between the first and last targeted ports. A source behind NAT can represent several clients.

The detector groups scans for 60 seconds per source and destination. It retains the first bare connection alert for each port in a scan and suppresses repeated bare connections on those ports during the cooldown. Application actions and connections with payload samples remain separate. Tracking is bounded to 4,096 source/destination pairs and 64 ports per pair. New pairs can be missed at capacity.

On Linux the agent attempts to open IPv4 and IPv6 raw TCP sockets. A kernel filter selects initial SYN headers and truncates them at the flags byte. Only contacts matching active listeners enter correlation. An isolated SYN without a matching accept after three seconds can produce a `syn_probe` alert. Packet loss, interruptions and spoofed addresses are possible. Traffic dropped before local delivery, unrelated ports and UDP are outside this monitor's scope.

The bundled systemd unit includes `CAP_NET_RAW`. If the monitor cannot open a socket, the agent logs a warning and still correlates accepted connections for that address family. Check `scan_coverage` at startup. Removing `CAP_NET_RAW` from `AmbientCapabilities` and `CapabilityBoundingSet` disables raw monitoring for the service. Restart after changing permissions.

Use `{"actions":["port_scan","syn_probe"]}` as a destination filter to route both alert types. `port_scan` uses `tcp` for both service ID and protocol. `syn_probe` uses the target's service ID and protocol. The default JSON webhook includes the scan details in `metadata`; for custom templates use `{{ index .Metadata "scan_ports" }}` and `{{ index .Metadata "scan_services" }}`.

### ICMP detection

Linux agents with `CAP_NET_RAW` passively monitor requests delivered to **all local addresses** in their network namespace, independently of the TCP listener list. Linux handles replies. The filter accepts code-zero IPv4 echo (8), timestamp (13) and address mask (17) requests and IPv6 echo requests (128). Only headers reach the monitor. Echo replies, ICMP errors and IPv6 neighbor discovery are excluded.

The optional top-level `icmp` object defaults to:

```json
{
  "icmp": {
    "enabled": true,
    "threshold": 3,
    "window_seconds": 10,
    "trusted_ips": []
  }
}
```

Requests are grouped by source IP, destination IP and type. After `window_seconds` (2–60), the agent reports a `ping` or, at `threshold` (2–1,000) echoes, an `icmp_probe`. Timestamp and address mask requests generate `icmp_unusual`. Counts and durations cover that window. A group can start once per minute; later echoes during cooldown still inform scan correlation. The agent tracks up to 4,096 groups. Policy changes clear pending ICMP groups. Shutdown flushes partial groups.

`trusted_ips` accepts up to 64 exact IPv4 or IPv6 addresses, for example `["192.0.2.10","2001:db8::1"]`. These sources are excluded from ICMP detection and ping correlation. TCP and file activity alerts remain active. Without raw socket access ICMP detection is unavailable. Check the `icmp_coverage` heartbeat or startup log.

For webhook routing use `{"protocols":["icmp"]}`. A ping up to one minute before a scan from the same IP to the same destination enriches the high-priority `port_scan` alert with `reconnaissance: "true"` and `ping_before_scan_ms`. Include `tcp` to receive those alerts too. Cross-canary discovery is generated by the managed backend.

## Alerts

Three standalone destinations are available and can be used together:

```json
{
  "alerts": {
    "variables": {
      "organization": "Example Corporation",
      "environment": "production"
    },
    "console": {
      "enabled": true,
      "filter": {},
      "template": "{{ index .Variables \"organization\" }}: {{ upper .Protocol }} {{ .ActionLabel }}{{ with .DecoyPath }} {{ . }}{{ end }} from {{ .RemoteIP }} to {{ .ServiceID }}"
    },
    "file": {
      "enabled": true,
      "path": "/var/lib/canary/alerts.jsonl",
      "filter": {"protocols": ["ssh", "smb", "rdp"]},
      "template": "{{ json . }}"
    },
    "webhooks": [
      {
        "id": "soc-webhook",
        "enabled": true,
        "url": "https://automation.example.net/hooks/canary",
        "headers": {
          "Authorization": "Bearer replace-with-a-secret",
          "X-Canary-Sensor": "{{ .AgentID }}"
        },
        "filter": {"protocols": ["ftp", "smb"], "actions": ["file_download", "write_denied", "delete_denied"]},
        "content_type": "application/json",
        "body_template": "{\"title\":{{ quote (printf \"%s on %s\" .ActionLabel .ServiceID) }},\"event_id\":{{ quote .ID }},\"source_ip\":{{ quote .RemoteIP }},\"labels\":{{ json .Metadata }}}"
      }
    ]
  }
}
```

- Console alerts are enabled by default and use structured agent logs.
- File alerts are disabled by default. When enabled without a path, they use `<data_dir>/alerts.jsonl`. The default template writes one JSON event per line. Custom output is appended with a newline and synced. Plan log rotation and restart to reopen a renamed file.
- Webhooks send one event per HTTPS POST with optional custom headers. The default content type is JSON. The agent refuses redirects.
- Each webhook has a separate queue under `<data_dir>/webhooks/` keyed by ID and URL. The queue stores the complete event, including any enabled payload sample. Templates are applied at delivery time. Failed requests retry every five seconds until a direct `2xx` response. Receivers should deduplicate by event ID.
- An empty filter matches every event. `services` matches service IDs, `protocols` matches service types and `actions` matches action keys. Values within a list are OR conditions; lists are combined with AND. These filters affect only their local destination. Managed delivery still receives all actions.
- `max_spool_events` limits pending events per queue. New arrivals to a full queue are dropped and logged. Invalid stored JSON is moved aside as `.corrupt`; locally unrenderable webhook events are retained as `.rejected`. Inspect and remove these files according to retention policy. They are outside the pending-event limit.

## Alert templates

Each destination has its own template, so fields can be added, renamed, omitted, or combined into custom wording. Templates use Go's non-executable `text/template` syntax.

Available variables:

| Variable | Description |
| --- | --- |
| `.ID` | Unique event ID |
| `.AgentID` | Canary agent ID |
| `.ServiceID` | Configured service ID |
| `.Protocol` | `http`, `ssh`, `smb`, and so on |
| `.OccurredAt` | Event time; use `.OccurredAt.Format "2006-01-02 15:04:05Z07:00"` for custom formatting |
| `.RemoteAddr` | Source address and port |
| `.RemoteIP` | Source IP only |
| `.RemotePort` | Source port only |
| `.LocalAddr` | Local listener address |
| `.Action` | Interaction type |
| `.ActionLabel` | Readable description, e.g. `file downloaded` |
| `.DecoyPath`, `.FileSize` | Configured virtual path and file size in bytes (strings, empty when unavailable) |
| `.Hostname`, `.Share` | Decoy hostname and configured SMB share, when available |
| `.Payload` | Base64-encoded bounded payload sample |
| `.Metadata` | Service and protocol metadata map |
| `.Variables` | User-defined values from `alerts.variables` |

Available helpers:

- `json VALUE` serializes any value as JSON.
- `quote STRING` safely emits a JSON string, including quotes.
- `upper STRING` and `lower STRING` change case.
- `join LIST SEPARATOR` joins strings.
- `default FALLBACK VALUE` supplies a fallback for an empty value.
- Standard template functions such as `printf`, `if`, `with`, and `index` are also available.

Use `quote` or `json` for every interpolated value inside a JSON template. For example:

```text
{"message":{{ quote (printf "Unexpected %s access" .Protocol) }},"source":{{ quote .RemoteIP }}}
```

Metadata values can be included with `index`, and `default` handles absent keys:

```text
Site: {{ index .Metadata "site" | default "unknown" }}
```

Global user-defined variables are useful for organization names, environments, routing identifiers, and wording shared by multiple destinations:

```text
{{ index .Variables "organization" }} / {{ index .Variables "environment" }}
```

An empty console template uses the default human-readable message. Empty file and webhook templates use the complete JSON event. Validation checks syntax, a sample render and the 64 KiB source limit. It cannot exercise every conditional branch or verify every metadata key. Rendered alerts are limited to 1 MiB.

Configuration files can contain webhook credentials and private-key paths. Restrict them to the `canary` service account with mode `0600`.
