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
command -v jq >/dev/null || { echo "missing required tool: jq" >&2; exit 1; }

./demo/run.sh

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
echo "PASS"
