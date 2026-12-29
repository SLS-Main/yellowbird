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

The same versioned HTTPS contract supports two deployments:

- On-premises: a conventional API service, PostgreSQL, queue, and object storage. A single-node package can initially combine these components.
- Cloudflare: Workers for the API, D1 for tenants/agents/configuration, Queues for alert ingestion and fan-out, Durable Objects where per-agent coordination is needed, R2 for signed release artifacts, and Pages for the console.

Cloudflare D1 is the database product (not D2). Alert bodies should enter Queues before downstream notification processing; D1 should store indexed alert records and state, not act as a high-volume queue.

## Security boundaries

- Enrollment and credential rotation will use short-lived one-time enrollment tokens and per-agent credentials.
- Bearer tokens are supported in this slice; mTLS can be enabled now and should be preferred for managed deployments.
- Binary updates will not execute arbitrary control-plane payloads. The planned updater requires signed manifests, digest verification, staged replacement, rollback, and an explicit local update policy.
- Orchestrator offline detection is server-side: a scheduled Worker or on-prem scheduler compares the last accepted heartbeat against tenant policy and emits one state-transition alert.

## Delivery phases

1. Harden the agent: protocol state machines, limits, metrics, fuzzing, package/release automation, and enrollment.
2. Implement the control-plane API, tenancy/RBAC, offline detection, notification routing, audit log, and fleet configuration.
3. Ship both Cloudflare and on-prem deployments behind conformance tests for the same API.
4. Add signed unattended updates, high availability, SIEM/webhook integrations, and long-term retention controls.
