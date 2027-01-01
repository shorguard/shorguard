#!/usr/bin/env bash
# End-to-end test: bring up the kind demo, then assert that sgctl reports the
# tier each demo workload is built to negotiate.
#
# Requires: docker, kind, kubectl, helm, go 1.24+, jq
# Usage:    ./hack/e2e.sh            (uses or creates the kind cluster)
#           TIMEOUT=240 ./hack/e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TIMEOUT="${TIMEOUT:-180}"
CERT_MANAGER="${CERT_MANAGER:-v1.22.0}"
command -v jq >/dev/null || { echo "missing required tool: jq" >&2; exit 1; }

./demo/run.sh

# For the sgctl creds checks at the end. Applied now so it starts up while the
# map checks run.
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER/cert-manager.yaml" >/dev/null

go build -o bin/sgctl ./cmd/sgctl
SGCTL=bin/sgctl

# src dst expected-worst-tier [required findings...]
CHECKS=(
  "payments/checkout      payments/ledger           PQ"
  "payments/checkout      payments/ledger-legacy    CLASSICAL  legacy_tls server_declined_pq weak_curve"
  "ml-serving/rag-api     ml-serving/vector-db      CLASSICAL  server_declined_pq weak_curve"
  "ml-serving/inference-gw ml-serving/llm-server    PLAINTEXT  plaintext"
  "agents/support-agent   agents/mcp-tools          CLASSICAL  server_declined_pq hello_retry weak_curve"
  "ml-training/trainer    ml-training/model-registry CNSA2"
)

check_all() {
  local json="$1" failed=0
  for c in "${CHECKS[@]}"; do
    read -r src dst want findings <<<"$c" || true
    local edge bad=0
    edge=$(jq -c --arg s "$src" --arg d "$dst" '
      [ .[] | select((.source.namespace + "/" + .source.workload) == $s
                 and (.dest.namespace   + "/" + .dest.workload)   == $d) ] | first // empty' <<<"$json")
    if [[ -z "$edge" ]]; then
      echo "  MISSING  $src -> $dst"
      failed=1
      continue
    fi
    local got
    got=$(jq -r '.worstTier' <<<"$edge")
    if [[ "$got" != "$want" ]]; then
      echo "  WRONG    $src -> $dst: worst tier $got, want $want  $(jq -c '{byTier,byGroup,findings}' <<<"$edge")"
      failed=1
      continue
    fi
    for f in $findings; do
      if [[ "$(jq -r --arg f "$f" '(.findings // {}) | has($f)' <<<"$edge")" != "true" ]]; then
        echo "  WRONG    $src -> $dst: missing finding $f  $(jq -c '.findings' <<<"$edge")"
        bad=1
      fi
    done
    if [[ $bad -eq 0 ]]; then echo "  ok       $src -> $dst  $want"; else failed=1; fi
  done
  return $failed
}

dump_debug() {
  echo "::group::debug: sgctl map"
  "$SGCTL" map -all || true
  echo "::endgroup::"
  echo "::group::debug: recent handshakes"
  "$SGCTL" handshakes -limit 50 || true
  echo "::endgroup::"
  echo "::group::debug: pods"
  kubectl get pods -A -o wide || true
  echo "::endgroup::"
  echo "::group::debug: agent logs"
  kubectl -n shorguard logs -l app.kubernetes.io/name=shorguard --tail=200 --prefix || true
  echo "::endgroup::"
  echo "::group::debug: ml-training logs"
  kubectl -n ml-training logs deploy/model-registry --tail=50 || true
  kubectl -n ml-training logs deploy/trainer --tail=50 || true
  echo "::endgroup::"
}

echo
echo "==> asserting tiers (timeout ${TIMEOUT}s)"
deadline=$((SECONDS + TIMEOUT))
while :; do
  json=$("$SGCTL" map -o json 2>/dev/null || echo '[]')
  if out=$(check_all "$json"); then
    echo "$out"
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "$out"
    echo "FAIL: expected edges did not appear within ${TIMEOUT}s" >&2
    dump_debug
    exit 1
  fi
  sleep 10
done

echo
echo "==> asserting the TLS 1.2 curve is reported"
# ledger-legacy only speaks TLS 1.2, so its group comes from ServerKeyExchange.
groups=$(jq -c '[ .[] | select(.source.workload == "checkout" and .dest.workload == "ledger-legacy") | .byGroup | keys[] ]' <<<"$json")
if [[ "$groups" != '["x25519"]' ]]; then
  echo "FAIL: checkout -> ledger-legacy groups are $groups, want [\"x25519\"]" >&2
  dump_debug
  exit 1
fi
echo "  ok"

echo
echo "==> asserting kubelet probe traffic is hidden by default and shown with -all"
# llm-server has an HTTP readinessProbe, so the kubelet on its node connects
# to it every 5s from the node's address (or its CNI gateway).
probe_edges='[ .[] | select(.source.kind == "node"
                       and (.dest.namespace + "/" + .dest.workload) == "ml-serving/llm-server") ]'
while :; do
  all_json=$("$SGCTL" map -all -o json 2>/dev/null || echo '[]')
  if [[ "$(jq "$probe_edges | length" <<<"$all_json")" -gt 0 ]]; then
    echo "  ok       -all shows $(jq -r "$probe_edges | first | .source.workload + \" -> ml-serving/llm-server \" + .worstTier" <<<"$all_json")"
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "FAIL: no node -> ml-serving/llm-server probe edge in sgctl map -all within ${TIMEOUT}s" >&2
    jq -c '.[] | select(.dest.workload == "llm-server") | {source, dest, port, worstTier}' <<<"$all_json" >&2 || true
    dump_debug
    exit 1
  fi
  sleep 5
done
json=$("$SGCTL" map -o json)
# By default the only thing talking to llm-server is inference-gw: a probe
# edge, or one misresolved as external, must not show up.
others=$(jq -c '[ .[] | select((.dest.namespace + "/" + .dest.workload) == "ml-serving/llm-server"
                              and (.source.namespace + "/" + .source.workload) != "ml-serving/inference-gw")
                      | {source, port, worstTier} ]' <<<"$json")
if [[ "$others" != "[]" ]]; then
  echo "FAIL: default sgctl map shows unexpected edges to llm-server: $others" >&2
  dump_debug
  exit 1
fi
echo "  ok       default map hides it"
"$SGCTL" map | tail -n 3 | sed 's/^/  /'

echo
echo "==> asserting the agents' own API negotiates a post-quantum key exchange"
# Kubelet readiness probes and the API server's pod proxy (sgctl) connect to
# the agents, which see those handshakes like any others.
own=$(jq -c '[ .[] | select(.dest.namespace == "shorguard" and .dest.workload == "shorguard-agent" and .port == 9477) ]' <<<"$all_json")
if [[ "$(jq 'length > 0 and all(.[]; .worstTier == "PQ" and (.byGroup | keys) == ["X25519MLKEM768"])' <<<"$own")" != "true" ]]; then
  echo "FAIL: connections to the agents' API are not all X25519MLKEM768: $own" >&2
  dump_debug
  exit 1
fi
agent_pod=$(kubectl -n shorguard get pods -l app.kubernetes.io/name=shorguard -o jsonpath='{.items[0].metadata.name}')
if kubectl get --raw "/api/v1/namespaces/shorguard/pods/$agent_pod:9477/proxy/v1/connections" >/dev/null 2>&1; then
  echo "FAIL: the agent API still answers plain HTTP" >&2
  exit 1
fi
echo "  ok       $(jq 'map(.count) | add' <<<"$own") connections, all X25519MLKEM768"

echo
echo "==> asserting -min-tier PQ exits 2"
set +e
"$SGCTL" map -min-tier PQ >/dev/null
rc=$?
set -e
if [[ $rc -ne 2 ]]; then
  echo "FAIL: sgctl map -min-tier PQ exited $rc, want 2" >&2
  exit 1
fi
echo "  ok"

echo
echo "==> asserting -min-tier gates only the shown rows"
# ml-training has a single CNSA2 edge, so the filtered view passes CNSA2,
"$SGCTL" map -n ml-training -min-tier CNSA2 >/dev/null || {
  echo "FAIL: sgctl map -n ml-training -min-tier CNSA2 exited $?, want 0" >&2; exit 1; }
# and JSON output is gated just like the table.
set +e
"$SGCTL" map -all -o json -min-tier PQ >/dev/null 2>&1
rc=$?
set -e
if [[ $rc -ne 2 ]]; then
  echo "FAIL: sgctl map -all -o json -min-tier PQ exited $rc, want 2" >&2
  exit 1
fi
echo "  ok"

echo
echo "==> preparing credentials"
kubectl -n cert-manager wait deploy --all --for=condition=Available --timeout=180s >/dev/null
# The webhook can refuse connections for a moment after it reports ready.
for i in $(seq 12); do
  kubectl apply -f hack/e2e-credentials.yaml >/dev/null && break
  [[ $i -lt 12 ]] || { echo "FAIL: could not create cert-manager test resources" >&2; exit 1; }
  sleep 5
done
kubectl -n creds wait certificate --all --for=condition=Ready --timeout=120s >/dev/null
# A TLS Secret with a post-quantum certificate. Its key is a marker that must
# never show up in sgctl's output.
kubectl -n creds create secret generic pq --type=kubernetes.io/tls \
  --from-file=tls.crt=internal/certs/testdata/mldsa65.pem --from-literal=tls.key=PRIVATE-KEY-MARKER \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# A user with only the built-in "view" role, which cannot read Secrets.
kubectl -n creds create serviceaccount viewer --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create clusterrolebinding creds-viewer --clusterrole=view --serviceaccount=creds:viewer \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
KUBECONFIG_VIEWER="$(mktemp)"
trap 'rm -f "$KUBECONFIG_VIEWER"' EXIT
kubectl config view --raw --minify --flatten >"$KUBECONFIG_VIEWER"
token=$(kubectl -n creds create token viewer)
KUBECONFIG="$KUBECONFIG_VIEWER" kubectl config set-credentials viewer --token="$token" >/dev/null
KUBECONFIG="$KUBECONFIG_VIEWER" kubectl config set-context --current --user=viewer >/dev/null

creds_fail() {
  echo "FAIL: $1" >&2
  "$SGCTL" creds -secrets || true
  kubectl -n creds get certificates,certificaterequests,secrets || true
  exit 1
}

echo
echo "==> asserting sgctl creds works with the view role and reads no Secrets"
json=$(KUBECONFIG="$KUBECONFIG_VIEWER" "$SGCTL" creds -o json) || creds_fail "sgctl creds failed as viewer"
# tier, key and findings of one credential
cred() { jq -r --arg k "$1" --arg n "$2" '.[] | select(.kind == $k and .name == $n) | [.tier, .key, (.findings // [] | join(","))] | join(" ")' <<<"$json"; }
[[ "$(cred Certificate p256)" == "CLASSICAL ECDSA P-256 weak_curve" ]] || creds_fail "Certificate p256 is '$(cred Certificate p256)'"
[[ "$(cred ConfigMap kube-root-ca.crt)" == CLASSICAL\ RSA-2048* ]] || creds_fail "ConfigMap kube-root-ca.crt is '$(cred ConfigMap kube-root-ca.crt)'"
jq -e '.[] | select(.name == "p256") | (.declared | not) and .certificates[0].spiffeId == "spiffe://example.org/ns/creds/sa/p256"' <<<"$json" >/dev/null \
  || creds_fail "Certificate p256 has no issued certificate or SPIFFE ID"
jq -e 'any(.[]; .kind == "Secret") | not' <<<"$json" >/dev/null || creds_fail "Secrets were read without -secrets"
echo "  ok"

echo
echo "==> asserting -min-tier cannot pass when Secrets are not readable"
set +e
KUBECONFIG="$KUBECONFIG_VIEWER" "$SGCTL" creds -secrets -min-tier CLASSICAL >/dev/null
rc=$?
set -e
[[ $rc -eq 1 ]] || creds_fail "sgctl creds -secrets -min-tier CLASSICAL as viewer exited $rc, want 1"
echo "  ok"

echo
echo "==> asserting sgctl creds -secrets"
json=$("$SGCTL" creds -n creds -secrets -o json) || creds_fail "sgctl creds -secrets failed"
[[ "$(cred Secret pq)" == "PQ ML-DSA-65 " ]] || creds_fail "Secret pq is '$(cred Secret pq)'"
[[ -z "$(cred Secret p256-tls)" ]] || creds_fail "Secret p256-tls should fold into its Certificate"
if grep -qE "PRIVATE-KEY-MARKER|$(printf PRIVATE-KEY-MARKER | base64)" <<<"$json"; then creds_fail "private key in the output"; fi
set +e
"$SGCTL" creds -n creds -min-tier PQ >/dev/null 2>&1
rc=$?
set -e
[[ $rc -eq 2 ]] || creds_fail "sgctl creds -min-tier PQ exited $rc, want 2"
echo "  ok"
"$SGCTL" creds -secrets | sed 's/^/  /'

echo
echo "==> asserting sgctl cbom"
CBOM="$(mktemp -d)/cbom.json"
"$SGCTL" cbom -secrets -name e2e >"$CBOM" || creds_fail "sgctl cbom failed"
if command -v cyclonedx >/dev/null; then
  cyclonedx validate --input-file "$CBOM" --input-format json --input-version v1_6 --fail-on-errors \
    || { echo "FAIL: the CBOM does not match the CycloneDX 1.6 schema" >&2; exit 1; }
elif [[ -n "${REQUIRE_CYCLONEDX:-}" ]]; then
  echo "FAIL: cyclonedx is not installed, so the CBOM was not validated" >&2
  exit 1
else
  echo "  skipped  schema validation (install cyclonedx-cli as \"cyclonedx\" to run it)"
fi
cbom_has() {
  jq -e "$2" "$CBOM" >/dev/null || { echo "FAIL: CBOM: $1" >&2; jq -c '.components[] | {"bom-ref", properties}' "$CBOM" >&2; exit 1; }
  echo "  ok       $1"
}
cbom_has "TLS 1.3 connection linked to its hybrid group" 'any(.components[]; ."bom-ref" == "tls:pod:payments/checkout>pod:payments/ledger:8443"
  and .cryptoProperties.protocolProperties == {type: "tls", version: "1.3", cryptoRefArray: ["algorithm:X25519MLKEM768"]})'
cbom_has "TLS 1.2 connection has its version" 'any(.components[]; ."bom-ref" == "tls:pod:payments/checkout>pod:payments/ledger-legacy:8443"
  and .cryptoProperties.protocolProperties.version == "1.2")'
cbom_has "plaintext is recorded on the server" 'any(.components[]; ."bom-ref" == "pod:ml-serving/llm-server"
  and any(.properties[]; .name == "shorguard:plaintext-from" and (.value | startswith("ml-serving/inference-gw 8080 http "))))'
cbom_has "certificate from a Secret" 'any(.components[]; .cryptoProperties.assetType == "certificate"
  and .cryptoProperties.certificateProperties.signatureAlgorithmRef != null
  and any(.evidence.occurrences[]; .location == "Secret creds/pq"))'
if grep -qE "PRIVATE-KEY-MARKER|$(printf PRIVATE-KEY-MARKER | base64)" "$CBOM"; then creds_fail "private key in the CBOM"; fi

# Restarts the agents, which empties the map, so the demo recording skips it.
if [[ -n "${E2E_TLS_MODES:-}" ]]; then
  redeploy() {
    helm upgrade shorguard deploy/helm/shorguard -n shorguard --set image.repository=shorguard-agent \
      --set image.tag=dev --set image.pullPolicy=Never "$@" >/dev/null
    kubectl -n shorguard rollout status ds/shorguard-agent --timeout=180s >/dev/null
  }
  echo
  echo "==> asserting the agent API with a certificate from a Secret"
  kubectl -n shorguard apply -f hack/e2e-agent-certificate.yaml >/dev/null
  kubectl -n shorguard wait certificate agent-api --for=condition=Ready --timeout=120s >/dev/null
  redeploy --set agent.tls.secretName=agent-api
  want=$(kubectl -n shorguard get secret agent-api -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -fingerprint -sha256)
  kubectl -n shorguard port-forward ds/shorguard-agent 19477:9477 >/dev/null &
  forward=$!
  got=""
  for _ in $(seq 15); do
    got=$(openssl s_client -connect 127.0.0.1:19477 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null) && break
    sleep 1
  done
  kill "$forward"
  [[ -n "$want" && "$got" == "$want" ]] || { echo "FAIL: agent serves '$got', want '$want'" >&2; dump_debug; exit 1; }
  "$SGCTL" map -o json >/dev/null || { echo "FAIL: sgctl map with agent.tls.secretName" >&2; dump_debug; exit 1; }
  echo "  ok"

  echo
  echo "==> asserting sgctl reads agents with TLS off"
  redeploy --set agent.tls.enabled=false
  "$SGCTL" map -o json >/dev/null || { echo "FAIL: sgctl map with agent.tls.enabled=false" >&2; dump_debug; exit 1; }
  echo "  ok"
fi

echo
echo "PASS"
