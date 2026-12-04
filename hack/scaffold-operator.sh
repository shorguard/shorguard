#!/usr/bin/env bash
# Scaffold the shorguard operator (planned for v0.2/v0.3) with Kubebuilder.
#
# The operator lives in its own Go module under ./operator so that the agent
# keeps zero third-party dependencies while the operator can use
# controller-runtime.
#
# Requires: kubebuilder v4+, go 1.24+
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
command -v kubebuilder >/dev/null || {
  echo "kubebuilder not found: https://book.kubebuilder.io/quick-start#installation" >&2
  exit 1
}
if [ -d "$ROOT/operator" ]; then
  echo "operator/ already exists; refusing to overwrite" >&2
  exit 1
fi

mkdir -p "$ROOT/operator"
cd "$ROOT/operator"

kubebuilder init \
  --domain shorguard.dev \
  --repo github.com/shorguard/shorguard/operator \
  --project-name shorguard-operator

# CryptoPolicy: desired minimum tiers per workload selector.
kubebuilder create api --group pq --version v1alpha1 --kind CryptoPolicy --resource --controller

# CryptoReport: per-namespace results written by the operator.
kubebuilder create api --group pq --version v1alpha1 --kind CryptoReport --resource --controller=false

echo
echo "Operator scaffolded in ./operator (API group pq.shorguard.dev/v1alpha1)."
echo "Next: fill in api/v1alpha1/*_types.go, then: make manifests generate test"
