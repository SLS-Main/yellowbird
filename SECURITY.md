# Security

## Reporting vulnerabilities

Do not open a public issue for a suspected vulnerability. Until a dedicated private reporting address is established, use GitHub private vulnerability reporting for this repository.

## Deployment guidance

- Place canaries on isolated hosts or network segments with no production credentials or sensitive data.
- Run as the dedicated unprivileged `canary` account. Use `CAP_NET_BIND_SERVICE` only when low ports are required.
- The supplied unit also grants `CAP_NET_RAW` for Linux SYN and ICMP detection. This capability permits raw network access, including transmission. The monitors only receive filtered headers. Remove `CAP_NET_RAW` from both capability lists for connection-only detection. Do not grant the binary global file capabilities or run the agent as root.
- ICMP monitoring covers all local addresses in the agent's network namespace, even with a specific TCP listen address. Set `icmp.enabled` to `false` locally to keep it disabled. Treat source IPs as observations: ICMP addresses can be spoofed, reused or shared across networks.
- Use mTLS or a scoped per-agent bearer token, restrict configuration and token files to the service account, and use a private CA where appropriate.
- Treat captured payloads and source addresses as security-sensitive data. Configure retention, access control, and privacy handling accordingly.
- Do not expose management endpoints on decoy interfaces. This agent makes only outbound control-plane connections.

The decoys are detection controls, not sandboxes. They intentionally implement a narrow protocol surface and must not execute attacker input.
