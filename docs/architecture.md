# Architecture

## Design goals

The platform favors safe deception, reliable alerting, constrained privileges, and operational simplicity. Go is used for static Linux builds, predictable resource usage, strong networking support, and a small deployment surface.

## Agent

The agent has four boundaries:

1. The configuration package owns strict schema validation and keeps bootstrap trust settings local.
2. The service supervisor prepares a complete replacement before starting handlers. It duplicates existing TCP sockets for unchanged listen addresses and reserves new ports. A failed bind, certificate load or cache write discards the staged sockets. Address changes that conflict with a live socket (such as changing a wildcard to a specific IP on the same port) require an intermediate configuration or restart.
3. Local alerts and managed delivery share one event ID. Each network destination owns a bounded queue. The agent syncs files and publishes them by rename; retries can duplicate delivery, so receivers deduplicate by event ID. Standalone console and file alerts need no managed queue.
4. The orchestrator client handles authenticated TLS. Heartbeat, alert upload and configuration polling run independently, with at most one in-flight request for each task. A listener failure ends the agent with an error so a supervisor can restart it.

Only a managed agent reads its last accepted remote configuration. At startup an invalid or unusable cache falls back to the local configuration. Each connection has deadlines, input capture is bounded, HTTP headers are capped, and no decoy invokes a shell or external process.

## Control planes

The versioned HTTPS contract separates the agent from the service implementation:

- [Cloudflare](dashboard.md): a Worker serves protected static assets and admin APIs on one hostname, and enrollment, bundled agent binaries and agent endpoints on a second. D1 stores configuration, token hashes and alert history. Queues buffers events and a scheduled handler checks health.
- [On premises](onprem.md): a single HTTPS server runs the same dashboard, API, event handling and delivery logic. The console uses a local administrator credential. SQLite commits incoming alerts and queued notifications in one transaction before acknowledging the batch. A timer handles retries, health checks and retention. All downloads are local.

## Security boundaries

- Enrollment exchanges a short-lived, single-use token for a scoped bearer credential. mTLS support is available in the Go client for compatible servers.
- Binary updates will not execute arbitrary control-plane payloads. The planned updater requires signed manifests, digest verification, staged replacement, rollback, and an explicit local update policy.
- Offline detection compares the last accepted heartbeat or enrollment time to a two-minute threshold. A database trigger emits one alert per offline transition.

## Planned improvements

1. Harden the agent: protocol state machines, limits, metrics, fuzzing and release automation.
2. Extend the control plane with tenancy/RBAC, credential rotation and audit history.
3. Add signed unattended updates, high availability and long-term retention controls.
