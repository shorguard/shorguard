# shorguard

**Know which of your Kubernetes workloads are actually quantum-safe. Not which ones you hope are.**

shorguard passively observes real TLS handshakes between pods, classifies every connection's key exchange by quantum readiness, and shows you a live map of your cluster, with first-class attention to AI workloads.

It never implements cryptography, never decrypts traffic, and never touches your workloads' private keys. It watches, inventories and scores.

<p align="center">
  <img src="https://shorguard.github.io/shorguard/demo.gif" alt="sgctl map listing pod-to-pod connections by quantum readiness tier against the kind demo cluster, then sgctl map -min-tier PQ exiting 2" width="900">
</p>

<p align="center"><sub>Recorded in CI against the <a href="#try-it-in-5-minutes-kind">kind demo</a> from <a href="demo/demo.tape"><code>demo/demo.tape</code></a>. Site: <a href="https://shorguard.github.io/shorguard/">shorguard.github.io/shorguard</a></sub></p>

> **Status: v0.2 pre-alpha.** The node agent, `sgctl map`, the `sgctl creds` certificate scan and the `sgctl cbom` export work. Policy CRDs and enforcement are on the [roadmap](#roadmap). Contributors welcome.

---

## Why now

On December 2, 2026, the NSA advised National Security System owners, operators, and vendors to **immediately accelerate the transition to post-quantum cryptography**, warning that adversaries are already collecting encrypted data to decrypt later.

The advisory lays out a three-step process:

1. **Inventory** cryptographic dependencies
2. **Assess** risk
3. **Triage** and implement

It also calls for tracking and reporting quantum-vulnerable systems and verifying vendor PQC readiness.

The technical advisory behind it asks for the kind of check shorguard does: "Deploy live traffic detection tuned to identify weak, legacy cryptography still in use."

On December 30, 2026, ODNI, ONCD, NSA, CISA and NIST [followed up](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) with a list of what to move first. It includes elliptic curves other than P-384 and P-521, such as P-256. NIST [moved its deadlines up](https://csrc.nist.gov/projects/crypto-transitions/timelines) the same day. For key establishment:

| Key exchange | Deprecated | Disallowed |
|---|---|---|
| ECDH on curves under 384 bits, such as P-256 | now | after 2027 |
| ECDH on P-384 and P-521 | after 2028 | after 2032 |

NIST still allows these curves as one half of a hybrid with ML-KEM, such as `SecP256r1MLKEM768`. The dates bind US federal systems, and NIST says it will keep updating the page, so check it before you plan around them.

Kubernetes has no native way to do any of this. shorguard automates steps 1 and 2 for containerized infrastructure, and gives you the evidence for step 3.

## The problem

Many clusters are already "kind of" post-quantum, mostly by accident:

- Kubernetes components built with Go 1.24+ negotiate the hybrid `X25519MLKEM768` key exchange by default.
- Service meshes like Istio can be switched into a PQC compliance mode.

But nobody can answer these questions today:

- **Which pod-to-pod connections actually negotiated a PQ key exchange?** Mixed Go/OpenSSL versions silently fall back to classical crypto with no warning.
- **Is the client or the server the reason it isn't PQ?** Fixing the wrong side wastes a sprint.
- **Which connections are PQ vs. CNSA 2.0 grade?** "Quantum-safe by default" usually means ML-KEM-768. CNSA 2.0 specifies ML-KEM-1024.
- **Is any internal traffic still plaintext?**
- **Are my AI workloads covered?** Prompts, RAG retrievals, fine-tuning data, model weights, and agent-to-tool (MCP) traffic are long-lived, high-value targets for harvest-now-decrypt-later.

Existing CBOM tools scan source code. Source code is not what's running. shorguard observes the live cluster.

## How it works

A DaemonSet agent on every node opens an `AF_PACKET` socket in the host network namespace and follows **new** TCP connections just long enough to read the cleartext opening:

- **TLS 1.3:** the negotiated key exchange group is in the ServerHello's `key_share` extension, in cleartext. No decryption needed.
- **TLS 1.2 and older:** flagged `legacy_tls` (no standard PQ key exchange exists for them). The curve is read from the server's ServerKeyExchange message, also in cleartext.
- **Plaintext:** HTTP/1.x, h2c, and Postgres without SSL are flagged `PLAINTEXT`. Postgres `SSLRequest` followed by TLS is handled correctly (pgvector users, this one's for you).

Connections are then resolved to Kubernetes workloads (Deployment, StatefulSet, DaemonSet, static control-plane pods) and aggregated per workload pair. Each connection is counted exactly once cluster-wide: the agent on the server's node records it, after Service DNAT, so Services resolve to real backends.

### Readiness tiers

| Tier | Meaning | Example key exchange groups |
|---|---|---|
| `PLAINTEXT` | No TLS at all | n/a |
| `CLASSICAL` | Quantum-vulnerable | `x25519`, `secp256r1`, `secp384r1`, any TLS 1.2 |
| `PQ` | Quantum-resistant key exchange, below CNSA 2.0 level | `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768` |
| `CNSA2` | ML-KEM-1024, the CNSA 2.0 key establishment level | `MLKEM1024`, `SecP384r1MLKEM1024` |
| `UNKNOWN` | Not TLS and not a recognised plaintext protocol | n/a |

Whether a *hybrid* containing ML-KEM-1024 satisfies a given CNSA 2.0 program is a policy decision; shorguard reports it as `CNSA2` and labels it clearly.

### Findings

| Finding | Meaning |
|---|---|
| `server_declined_pq` | The client offered a PQ group, the server picked a classical one. **Fix the server.** |
| `client_no_pq` | The client never offered a PQ group. **Fix the client.** |
| `legacy_tls` | TLS 1.2 or older |
| `mixed_tiers` | The same workload pair negotiated different tiers over time (version skew, partial rollout, downgrade) |
| `deprecated_group` | Pre-standard PQ draft group such as `X25519Kyber768Draft00` |
| `weak_curve` | Classical key exchange on a curve under 384 bits (`secp256r1`, `x25519`), which hits NIST's deadline first. Covers TLS 1.3 and older versions. NIST doesn't list `x25519` by name; shorguard includes it because its strength matches P-256 |
| `hello_retry` | Server forced a HelloRetryRequest (extra round trip) |
| `plaintext` | No TLS |

## Try it in 5 minutes (kind)

Requires docker, kind, kubectl, helm and Go 1.24+.

```bash
git clone https://github.com/shorguard/shorguard && cd shorguard
make demo
```

This creates a 3-node kind cluster, installs the agent with Helm, deploys a deliberately mixed set of workloads (payments, RAG, LLM serving, an MCP tool server, and an ML-KEM-1024 model registry), waits 30 seconds and prints the map. Expected shape of the output (control-plane rows omitted, counts will vary):

```
SOURCE                     DEST                        PORT  TIER       GROUP           COUNT  NOTES
ml-serving/inference-gw    ml-serving/llm-server       8080  PLAINTEXT  http            10     plaintext
agents/support-agent       agents/mcp-tools            8443  CLASSICAL  secp256r1       6      hello_retry,server_declined_pq,weak_curve
ml-serving/rag-api         ml-serving/vector-db        6333  CLASSICAL  x25519          8      server_declined_pq,weak_curve
payments/checkout          payments/ledger-legacy      8443  CLASSICAL  x25519          5      legacy_tls,server_declined_pq,weak_curve
payments/checkout          payments/ledger             8443  PQ         X25519MLKEM768  5
ml-training/trainer        ml-training/model-registry  8443  CNSA2      MLKEM1024       6

40 connections from 3 agent(s) | PLAINTEXT 25% | CLASSICAL 48% | PQ 13% | CNSA2 15%
```

Then:

```bash
go run ./cmd/sgctl map -n payments          # one namespace (or a comma-separated list)
go run ./cmd/sgctl handshakes -limit 10     # individual handshakes, offered vs selected groups
go run ./cmd/sgctl map -min-tier PQ         # exits 2 if anything is below PQ (CI gate)
go run ./cmd/sgctl map -all                 # also show kubelet probes and UNKNOWN rows
make demo-down
```

### What `sgctl map` hides by default

Two kinds of rows are left out unless you pass `-all`. The footer says how many were hidden.

- **Node-local traffic.** Connections from a node, or from a `hostNetwork` pod (which shares the node's IP), to a workload pod. That is mostly kubelet liveness, readiness and startup probes, which are often plain HTTP by design and would otherwise drown the map and trip `-min-tier`. The agent recognises the node's InternalIP and ExternalIP, plus the first address of the node's pod CIDR, which bridge and ptp CNIs use as the source of node-to-pod traffic. Node traffic to the control plane (kubelet to kube-apiserver, apiserver to etcd) and node to node traffic stay visible, because that is real cluster TLS.
- **UNKNOWN rows.** Non-TLS streams the agent could not recognise.

`-min-tier` gates exactly the rows that are shown, in both table and `-o json` output, after `-n` and the filters above. So `sgctl map -min-tier PQ` ignores probe traffic, and `sgctl map -all -min-tier PQ` fails on it. If any agent can't be read, the gate fails with exit 1, because it can't vouch for connections it didn't see. The violation message goes to stderr so JSON output stays parseable, and an invalid tier name is an error (exit 1) rather than a silent pass.

## Scan certificates: `sgctl creds`

`sgctl map` covers key exchange. `sgctl creds` covers the other half, signatures: which certificates in the cluster use keys a quantum computer could forge, and which are ready for ML-DSA.

```bash
sgctl creds                      # cert-manager certificates and trust bundles in ConfigMaps
sgctl creds -secrets             # also kubernetes.io/tls Secrets
sgctl creds -n payments -o json  # one namespace, every certificate in each chain
sgctl creds -min-tier PQ         # exits 2 if any credential is below PQ
```

NIST's [December 30 dates](https://csrc.nist.gov/projects/crypto-transitions/timelines) for signing:

| Signing key | Deprecated | Disallowed |
|---|---|---|
| ECDSA on curves under 384 bits such as P-256, and Ed25519 | now | after 2027 |
| RSA (2048 bits and up), ECDSA on P-384 and P-521, Ed448 | after 2028 | after 2032 |

**What it reads.** It runs with your own kubectl access. The agent isn't involved and the chart's RBAC doesn't change.

| Source | When | Access needed |
|---|---|---|
| cert-manager `Certificate` and `CertificateRequest` | default, if installed | the built-in `view` role |
| CA certificates in ConfigMaps, such as `kube-root-ca.crt`, Istio's root and SPIRE's bundle | default | the built-in `view` role |
| `tls.crt` and `ca.crt` in `kubernetes.io/tls` Secrets | only with `-secrets` | list on Secrets |

The API server can only return whole Secrets, so with `-secrets` the kubectl process receives `tls.key` too. It is told to print only the two certificate fields, so the key never reaches `sgctl` or its output.

**Tiers.** A credential gets the worst tier across its certificates, and each certificate gets the worse of its key and the signature on it. A self-signed root is rated on its key alone. RSA, ECDSA and EdDSA are `CLASSICAL`. ML-DSA-44, ML-DSA-65, SLH-DSA, LMS and XMSS are `PQ`. ML-DSA-87, the CNSA 2.0 signature level, is `CNSA2`. Anything else, including composite ML-DSA, is `UNKNOWN`, which fails every `-min-tier`.

| Note | Meaning |
|---|---|
| `weak_curve` | Key on a curve under 384 bits, or Ed25519, which hits NIST's deadline first |
| `outlives_deadline` | Valid past the date NIST disallows signing with its key |
| `classical_issuer` | Post-quantum key, but signed by a classical CA. **Fix the issuer.** |
| `weak_rsa` | RSA under 2048 bits, already disallowed |
| `sha1_signature` | Signed over SHA-1 |
| `spiffe` | The certificate carries a SPIFFE ID |
| `declared` | No issued certificate was readable, so the key comes from the `Certificate` spec |

**What it misses.** SVIDs that SPIRE or a service mesh delivers straight to a workload are held in memory, not in the API, so only their trust bundle shows up. SVIDs issued through cert-manager show up while their `CertificateRequest` exists. Certificates in Opaque Secrets, in ConfigMap `binaryData` or inside images aren't read, and neither are SSH keys or JWT signing keys.

## Export a CBOM: `sgctl cbom`

`sgctl cbom` writes the connections and the certificates into one [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) cryptography bill of materials, for tools and auditors that want a machine-readable inventory.

```bash
sgctl cbom -name prod-eu > cbom.json            # -name labels the cluster
sgctl cbom -secrets -n payments > cbom.json     # one namespace, with TLS Secrets
sgctl cbom -only certificates > cbom.json       # without the agents
```

It reads what `sgctl map` and `sgctl creds` read, with the same access.

| In the cluster | In the CBOM |
|---|---|
| Workloads and nodes | `application` and `platform` components |
| TLS between two workloads on a port | a `protocol` asset with the TLS version and links to its key exchange groups. Both workloads depend on it |
| Key exchange and signature algorithms | `algorithm` assets with their NIST quantum security level, which is 0 for quantum-vulnerable ones. A hybrid is a `combiner` that depends on both halves |
| Certificates | `certificate` assets, one per certificate however many objects hold it, with every location listed |
| Public keys | `related-crypto-material` assets. Private keys are never included |
| Plaintext and unrecognised connections | `shorguard:plaintext-from` and `shorguard:unclassified-from` properties on the workload that accepted them, since they are not cryptographic assets |

Tiers and findings are in `shorguard:tier` and `shorguard:finding` properties. Anything the scan left out or could not read is in the `shorguard:scan:*` properties of the document's metadata, and the inventory is always marked `incomplete`, because shorguard only sees connections made while it runs.

A CBOM names your workloads, their traffic and external addresses they talk to, so treat it as internal. It doesn't list cipher suites. TLS versions need an agent as new as `sgctl`; with an older one they are left out.

## Install on a real cluster

Every release tag publishes:

- the agent image `ghcr.io/shorguard/shorguard-agent` (linux/amd64 and linux/arm64)
- the Helm chart `oci://ghcr.io/shorguard/charts/shorguard`
- `sgctl` binaries for Linux, macOS and Windows on the [releases page](https://github.com/shorguard/shorguard/releases)

```bash
helm install shorguard oci://ghcr.io/shorguard/charts/shorguard \
  -n shorguard --create-namespace

# or from a checkout (uses the image tag matching the chart's appVersion)
helm install shorguard deploy/helm/shorguard -n shorguard --create-namespace

./sgctl map    # or: go build -o sgctl ./cmd/sgctl
```

The agent image from `main` is published too, as `:main` and `:sha-<commit>`, for trying unreleased changes (`--set image.tag=main --set image.pullPolicy=Always`). To use your own registry, build with `docker build --target agent -t <registry>/shorguard-agent:<tag> .` and pass `--set image.repository=... --set image.tag=...`.

`sgctl` uses your kubectl context and reads agents through the API server's pod proxy. Bind the `shorguard-reader` Role (created by the chart) to anyone who should run it.

The agent also serves `/metrics` (Prometheus), `/v1/connections` and `/v1/handshakes` on port 9477 over [post-quantum TLS](#the-agents-own-api), and can log every handshake as JSON (`agent.logHandshakes=true`) for SIEM ingestion.

### The agent's own API

The agent serves its API over TLS 1.3 and picks the hybrid post-quantum `X25519MLKEM768` key exchange whenever the client supports it. All of it is Go's standard `crypto/tls`. You can check it with shorguard itself: `sgctl map -all -n shorguard` shows who connects to the agents and with which key exchange.

- **Clients without post-quantum support still connect**, over classical TLS 1.3, and show up as `CLASSICAL`. The API server and kubelet support it from Kubernetes 1.33.
- **The certificate is self-signed by default.** Each agent generates it in memory, so the chart needs no Secret and no extra RBAC. That stops anyone recording the traffic to decrypt later. It doesn't prove to a client that it reached the real agent. `sgctl` doesn't lose anything by that, because it goes through the API server's pod proxy, which never verifies pod certificates.
- **To use your own certificate**, set `agent.tls.secretName` to a `kubernetes.io/tls` Secret in the release namespace, for example one issued by cert-manager. Agents pick up renewals within a minute or so of the kubelet updating the mounted Secret, without a restart.
- **To turn TLS off**, set `agent.tls.enabled=false`.

**Prometheus** needs to scrape over HTTPS. The pods carry a `prometheus.io/scheme: https` annotation, but with the self-signed certificate the scrape job also needs this (or use your own certificate and its CA):

```yaml
tls_config:
  insecure_skip_verify: true
```

With a `PodMonitor`, use `port: https`, `scheme: https` and `tlsConfig.insecureSkipVerify: true`.

**Upgrading from v0.2.0 or older:** upgrade `sgctl` first, everywhere it runs, and the chart second. New `sgctl` reads old and new agents. Old `sgctl` can't read agents that use TLS, and its `-min-tier` check then **passes** with only a warning on stderr. From v0.2.1, `-min-tier` fails if any agent can't be read.

### Run without Kubernetes

The agent works on any Linux host, which is handy for development:

```bash
make build
sudo ./bin/shorguard-agent -no-k8s -listen 127.0.0.1:9477
./bin/sgctl map -agent-url http://127.0.0.1:9477
```

Without the chart, TLS is off unless you pass `-tls`. Then use an `https://` URL with `-agent-insecure` for the self-signed certificate, or `-agent-ca ca.pem` with your own (`-tls-cert` and `-tls-key` on the agent).

## Design principles

1. **Never roll our own crypto.** shorguard observes and reports. Remediation uses the platform's own libraries.
2. **Payload-blind.** Only the cleartext handshake is parsed. No application data is captured or stored.
3. **Zero-touch install.** No sidecars, no app changes, no access to your private keys, read-only RBAC.
4. **Zero third-party dependencies in the agent.** It runs privileged on every node, so its supply chain is the Go standard library and nothing else.
5. **Speak compliance.** Output maps to NSA's Inventory, Assess, Triage steps.
6. **Standards out.** Prometheus and CycloneDX CBOM today; OpenTelemetry and SARIF next.

## Architecture

```
              sgctl  ──(kubectl / API server pod proxy)──┐
                                                         ▼
┌────────────────────┐   ┌────────────────────┐   ┌────────────────────┐
│ node agent         │   │ node agent         │   │ node agent         │
│  AF_PACKET capture │   │  AF_PACKET capture │   │  AF_PACKET capture │
│  TCP reassembly    │   │  TCP reassembly    │   │  TCP reassembly    │
│  TLS hello parser  │   │  TLS hello parser  │   │  TLS hello parser  │
│  pod resolver      │   │  pod resolver      │   │  pod resolver      │
│  :9477 API/metrics │   │  :9477 API/metrics │   │  :9477 API/metrics │
└────────────────────┘   └────────────────────┘   └────────────────────┘
```

| Path | What it is |
|---|---|
| `internal/tlsparse` | ClientHello / ServerHello / HelloRetryRequest / TLS 1.2 curve parser (fuzzed) |
| `internal/tier` | TLS group registry and tier classification |
| `internal/capture` | AF_PACKET source, TCP reassembly, protocol detection |
| `internal/k8s` | Minimal read-only API client and IP-to-workload resolver |
| `internal/store` | Dedupe, aggregation, HTTP API, Prometheus metrics |
| `internal/apitls` | TLS settings and certificate for the agent's own API |
| `internal/certs` | Certificate parser and signature algorithm classification (fuzzed) |
| `internal/cbom` | CycloneDX 1.6 CBOM model and algorithm properties |
| `cmd/shorguard-agent` | The DaemonSet binary |
| `cmd/sgctl` | The CLI |
| `deploy/helm/shorguard` | Helm chart |
| `demo/` | kind demo and the `tlsdemo` traffic generator |

## AI workloads

AI infrastructure is where harvest-now-decrypt-later hurts most: training data, embeddings, prompts and model weights stay valuable for years, and agent-to-tool (MCP) traffic is the newest and least hardened path. The demo models these paths explicitly, and AI-specific detection and policy packs are on the roadmap.

## Roadmap

### v0.1: "The Map"

- [x] Node agent: AF_PACKET capture, TCP reassembly, TLS 1.3 ServerHello / HRR parsing
- [x] TLS 1.2 curve detection (ServerKeyExchange)
- [x] Plaintext detection (HTTP/1.x, h2c, Postgres) and Postgres SSLRequest handling
- [x] Pod/workload attribution, exactly-once counting across nodes
- [x] Tier classification and findings
- [x] `sgctl map` / `sgctl handshakes`, `-min-tier` CI gate
- [x] Prometheus metrics
- [x] Helm chart and kind demo
- [x] Published images (ghcr.io) and Helm chart (OCI)
- [x] End-to-end test in CI (kind)
- [ ] Launch write-up tied to the NSA advisory

### v0.2: "The Inventory"

- [x] Credential scanner, `sgctl creds` (TLS Secrets, cert-manager, SPIFFE IDs and trust bundles): signature algorithms, ML-DSA readiness
- [x] CycloneDX 1.6 CBOM export, `sgctl cbom`
- [x] Serve the agent API over TLS with hybrid PQ key exchange (eat our own dog food)

Coming in later v0.2.x releases:

- [ ] OpenTelemetry export, starter Grafana dashboard
- [ ] Watch-based resolver (replace polling), IPv6 extension headers

### v0.3: "The Policy"

- [ ] Operator with `CryptoPolicy` / `CryptoReport` CRDs (`pq.shorguard.dev/v1alpha1`, scaffold: `hack/scaffold-operator.sh`)
- [ ] Policy packs: `cnsa2`, `nist-transition`, `ai-workloads`
- [ ] Admission webhook (opt-in deny mode), SARIF output

### Later

- [ ] eBPF capture path for high-throughput nodes
- [ ] QUIC / HTTP/3
- [ ] Image-level analysis (which crypto libraries and versions ship in each image)
- [ ] Remediation hints per runtime
- [ ] CNCF Sandbox application

## Example policy (v0.3 preview)

```yaml
apiVersion: pq.shorguard.dev/v1alpha1
kind: CryptoPolicy
metadata:
  name: cnsa2-ai-workloads
spec:
  selector:
    matchLabels:
      ai.workload: inference
  keyExchange:
    minimumTier: CNSA2
  action: alert   # alert | deny (admission) | report
```

## Known limitations (v0.2)

- Only connections opened **after** the agent starts are observed.
- TLS on non-TCP transports (QUIC) and TLS inside STARTTLS-style protocols other than Postgres are reported as `UNKNOWN`.
- For TLS 1.2 and older, the curve is reported for ECDHE with a certificate. Resumed sessions have no key exchange to report, and RSA, finite-field DHE and PSK suites show the TLS version (`TLS1.2`) in the GROUP column instead.
- IPv6 packets with extension headers are skipped.
- The resolver polls the API server every 15s. A handshake with an unknown IP inside a pod CIDR (usually a pod newer than the last poll) is held for up to 30s while the resolver refreshes every 2s, so it gets recorded by name. A pod that comes and goes within that window shows under its IP.
- Packet capture is userspace; very high-throughput nodes will want the planned eBPF path.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

Apache-2.0

## References

- NSA, "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect Nation" (Dec 2, 2026)
- NSA, ["Immediate Actions to Push Toward Post-Quantum"](https://www.aha.org/system/files/media/file/2026/12/national-security-agency-cybersecurity-advisory-immediate-actions-to-push-toward-post-quantum-december-2026.pdf) (advisory PP-26-4956, December 2026)
- ODNI, ONCD, NSA, CISA and NIST, ["USG Follow-Up Joint Statement on Post-Quantum Cryptography"](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/) (Dec 30, 2026)
- NIST, [Cryptographic transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) (updated Dec 30, 2026; supersedes the dates in SP 800-131A and IR 8547)
- NSA, Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- IETF [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) (hybrid ML-KEM key agreement for TLS 1.3) and draft-ietf-tls-mlkem
- Kubernetes blog, "Post-Quantum Cryptography in Kubernetes" (July 2025)
- CycloneDX CBOM specification
