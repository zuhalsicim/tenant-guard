#!/usr/bin/env bash
# Copyright 2026 Zuhal Karadavut
# SPDX-License-Identifier: Apache-2.0

# Deploys the chart on a kind cluster next to throwaway PostgreSQL, Redis and Keycloak,
# then sends real requests: no token (401), a Keycloak user token (200, metered),
# another tenant's token (sees nothing). Expects the image tenant-guard-gateway:ci in kind.
set -euo pipefail

kubectl create configmap keycloak-realm --from-file=realm-tenant-guard.json=keycloak/realm-tenant-guard.json
kubectl apply -f deploy/kind/dependencies.yaml
kubectl create secret generic inference-gateway-db-owner \
  --from-literal=url=postgresql+asyncpg://postgres:postgres@postgres:5432/tenant_guard
kubectl create secret generic inference-gateway-db \
  --from-literal=url=postgresql+asyncpg://tg_app:kind-app-password@postgres:5432/tenant_guard \
  --from-literal=password=kind-app-password
kubectl create secret generic inference-gateway-redis --from-literal=url=redis://redis:6379/0
kubectl create secret generic inference-gateway-upstream --from-literal=client-secret=gateway-service-secret

kubectl wait --for=condition=available deployment/postgres deployment/redis --timeout=180s
kubectl wait --for=condition=available deployment/keycloak --timeout=420s

helm install inference-gateway deploy/helm/inference-gateway \
  -f deploy/helm/inference-gateway/values-kind.yaml --wait --timeout 5m
kubectl get pods -o wide

kubectl port-forward svc/inference-gateway 8000:80 >/tmp/pf-gw.log 2>&1 &
kubectl port-forward svc/keycloak 8080:8080 >/tmp/pf-kc.log 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
for _ in $(seq 30); do curl -sf localhost:8000/healthz >/dev/null && curl -sf localhost:8080/realms/tenant-guard >/dev/null && break; sleep 1; done

echo "--- readiness"
curl -sf localhost:8000/readyz | jq .

echo "--- no token"
test "$(curl -s -o /dev/null -w '%{http_code}' localhost:8000/v1/models)" = 401

token() {
  curl -sf -d grant_type=password -d client_id=tg-cli -d username="$1" -d password=test-password \
    localhost:8080/realms/tenant-guard/protocol/openid-connect/token | jq -r .access_token
}
ALICE=$(token alice)   # tenant acme, member
BOB=$(token bob)       # tenant globex, member

echo "--- chat completion as alice (gateway -> fake upstream with a client-credentials token)"
curl -sf -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' \
  -d '{"model":"fake-small","messages":[{"role":"user","content":"hello from kind"}]}' \
  localhost:8000/v1/chat/completions | jq .

echo "--- usage: alice sees 1 record, bob sees 0"
test "$(curl -sf -H "Authorization: Bearer $ALICE" localhost:8000/v1/usage | jq '.data | length')" = 1
test "$(curl -sf -H "Authorization: Bearer $BOB" localhost:8000/v1/usage | jq '.data | length')" = 0

echo "--- metrics"
METRICS=$(curl -sf localhost:8000/metrics)
printf '%s\n' "$METRICS" | grep '^gateway_tokens_total'
if grep -q 'tenant=' <<<"$METRICS"; then
  echo "unexpected tenant label in /metrics" >&2
  exit 1
fi
echo "kind smoke test passed"
