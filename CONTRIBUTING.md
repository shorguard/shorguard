# Contributing to shorguard

Thanks for helping make Kubernetes quantum-safe for real.

## Ground rules

1. **No cryptography implementations.** shorguard observes and reports. It
   never implements or ships cryptographic primitives.
2. **Payload-blind.** Code must never read past the cleartext handshake.
3. **Zero third-party dependencies in the agent** (`cmd/shorguard-agent` and
   `internal/`). It runs privileged on every node, so its supply chain stays
   as small as possible. If you think a dependency is worth it, open an issue
   first.

## Getting started

```bash
make lint test build     # gofmt, vet, tests, binaries in ./bin
make fuzz                # fuzz the TLS parser for 60s
make demo                # kind cluster + mixed workloads + sgctl map
```

You can also run the agent on any Linux box without Kubernetes:

```bash
sudo ./bin/shorguard-agent -no-k8s -listen 127.0.0.1:9477
./bin/sgctl map -agent-url http://127.0.0.1:9477
```

## Good first areas

- **Key exchange groups:** keep `internal/tier` in sync with the IANA registry
- **Protocols:** detect TLS inside more protocols (MySQL, SMTP STARTTLS, Redis)
- **Policy packs:** CNSA 2.0, NIST transition, BSI, ANSSI, ASD ISM
- **Workload fingerprints:** recognise AI and data platforms (vector DBs,
  inference servers, MCP servers)
- **Dashboards:** Grafana, Splunk, Elastic, Datadog
- **Docs and demos**

## Pull requests

- Keep PRs focused, with tests for new behaviour.
- Parser changes need a test with real handshake bytes (see
  `internal/tlsparse/tlsparse_test.go`) and should survive `make fuzz`.
- Sign off your commits (Developer Certificate of Origin):
  `git commit -s -m "..."`. By signing off you certify the DCO at
  https://developercertificate.org.

## Code of conduct

Be kind and constructive. We follow the
[Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
