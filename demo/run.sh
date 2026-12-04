#!/usr/bin/env bash
# Spin up a local kind cluster with shorguard and a mixed set of workloads,
# then print the quantum readiness map.
#
# Requires: docker, kind, kubectl, helm, go 1.24+
set -euo pipefail

CLUSTER="${CLUSTER:-shorguard-demo}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

for bin in docker kind kubectl helm go; do
  command -v "$bin" >/dev/null || { echo "missing required tool: $bin" >&2; exit 1; }
done

if ! kind get clusters | grep -qx "$CLUSTER"; then
  echo "==> creating kind cluster $CLUSTER"
  kind create cluster --config demo/kind-config.yaml --name "$CLUSTER"
fi
kubectl config use-context "kind-$CLUSTER" >/dev/null

echo "==> building images"
docker build -q -t shorguard-agent:dev --target agent .
docker build -q -t shorguard-tlsdemo:dev -f demo/tlsdemo/Dockerfile .
kind load docker-image shorguard-agent:dev shorguard-tlsdemo:dev --name "$CLUSTER"

echo "==> installing shorguard"
helm upgrade --install shorguard deploy/helm/shorguard \
  --namespace shorguard --create-namespace \
  --set image.repository=shorguard-agent --set image.tag=dev --set image.pullPolicy=Never
kubectl -n shorguard rollout status ds/shorguard-agent --timeout=120s

# Agents only see connections opened after they start, so deploy (or restart)
# the demo workloads after the agents are ready.
echo "==> deploying demo workloads"
kubectl apply -f demo/workloads.yaml
for ns in payments ml-serving agents ml-training; do
  kubectl -n "$ns" rollout restart deploy >/dev/null
done
for ns in payments ml-serving agents ml-training; do
  kubectl -n "$ns" rollout status deploy --timeout=180s
done

echo "==> letting traffic flow for 30s"
sleep 30

echo
go run ./cmd/sgctl map
echo
echo "Try:   go run ./cmd/sgctl map -n payments"
echo "       go run ./cmd/sgctl handshakes -limit 10"
echo "       go run ./cmd/sgctl map -min-tier PQ; echo \"exit=\$?\""
echo "Clean up with: kind delete cluster --name $CLUSTER"
