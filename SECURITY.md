# Security Policy

shorguard runs with CAP_NET_RAW on every node of a cluster, so we take its own
security seriously.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report privately through GitHub's private vulnerability reporting:
**Security tab → Report a vulnerability** on
https://github.com/shorguard/shorguard.

Include what you found, how to reproduce it, and the impact you expect. We aim
to acknowledge reports within 3 business days and to agree on a disclosure
timeline with you.

## Scope

In scope:

- The agent (`cmd/shorguard-agent`, `internal/...`), in particular the packet
  and TLS parsers, which handle untrusted input from the network
- `sgctl`
- The Helm chart's default permissions and security context

Out of scope:

- The demo workloads in `demo/` (intentionally insecure: self-signed certs,
  skipped verification, plaintext traffic)

## Design guarantees we treat as security bugs if broken

- The agent never captures, stores or exports application payloads. It reads
  only the cleartext TLS ClientHello/ServerHello and the first bytes needed to
  identify plaintext protocols.
- The agent never requests or reads your workloads' private keys and never
  decrypts the traffic it observes. The only private key it holds is the one
  for its own API: generated in memory, or from the Secret you name in
  `agent.tls.secretName`.
- The agent's Kubernetes permissions are read-only.
