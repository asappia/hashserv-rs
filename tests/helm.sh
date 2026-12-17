#!/usr/bin/env bash
# Only the ephemeral, locally created kind context is used below.
set -euo pipefail
chart=charts/hashserv-rs
helm lint --strict "$chart"
helm template demo "$chart" > /tmp/internal.yaml
helm template demo "$chart" --set postgresql.mode=external,postgresql.external.host=pg.example.org,postgresql.external.caSecret=db-root > /tmp/external.yaml
helm template demo "$chart" -f deploy/portal-values.yaml > /tmp/portal.yaml
helm template demo "$chart" -f deploy/portal-values.yaml --set portal.tokenTTLDays=100,portal.limits.bodyTimeoutSeconds=7,limits.writerRows=9,limits.privateStats=true --set-json 'ingress.trustedProxies=["192.0.2.1"]' > /tmp/portal100.yaml
if helm template bad "$chart" --set limits.writerRows=0 >/dev/null 2>&1; then exit 1; fi
if helm template bad "$chart" -f deploy/portal-values.yaml --set portal.tokenTTLDays=0 >/dev/null 2>&1; then exit 1; fi
if helm template bad "$chart" -f deploy/portal-values.yaml --set portal.adminSubjects=admin >/dev/null 2>&1; then exit 1; fi
helm template demo "$chart" -f deploy/single-values.yaml > /tmp/single.yaml
helm template demo "$chart" -f deploy/portal-values.yaml -f deploy/mixed-values.yaml --set portal.accessMode=policy > /tmp/mixed.yaml
helm template demo "$chart" -f deploy/portal-values.yaml -f deploy/split-values.yaml > /tmp/split.yaml
helm template demo "$chart" -f deploy/portal-values.yaml -f deploy/split-values.yaml --set servers.developers.replicas=2,servers.mirror.mode=readOnly > /tmp/scaled.yaml
helm template demo "$chart" -f deploy/portal-values.yaml --set-json 'servers={}' --set-string ingress.server= > /tmp/portalonly.yaml
if helm template bad "$chart" -f deploy/portal-values.yaml --set portal.tokenTTL=86400 >/dev/null 2>&1; then exit 1; fi
helm template demo "$chart" --set servers.mirror.mode=readOnly > /tmp/readonly.yaml
helm template demo "$chart" -f deploy/portal-values.yaml -f deploy/personal-values.yaml > /tmp/personal.yaml
if helm template bad "$chart" --set servers.bad.mode=invalid >/dev/null 2>&1; then exit 1; fi
if helm template bad "$chart" -f deploy/single-values.yaml --set ingress.enabled=true >/dev/null 2>&1; then exit 1; fi
digest="sha256:$(printf 'a%.0s' {1..64})"
helm template demo "$chart" -f deploy/portal-values.yaml --set-string image.digest="$digest" > /tmp/digest.yaml
helm template demo "$chart" --set servers.mirror.mode=readOnly --set-string image.digest="$digest" > /tmp/migrate.yaml
if helm template bad "$chart" --set-string image.digest=sha256:bad >/dev/null 2>&1; then exit 1; fi
for ingress in aks-ingress aks-traefik; do
  helm template demo "$chart" -f deploy/portal-values.yaml -f "deploy/$ingress.yaml" > "/tmp/$ingress.yaml"
done
for bad in '[]' '["0.0.0.0/0"]' '["::/0"]'; do
  if helm template bad "$chart" -f deploy/portal-values.yaml --set-json "ingress.trustedProxies=$bad" >/dev/null 2>&1; then exit 1; fi
done
if helm template bad "$chart" -f deploy/portal-values.yaml --set ingress.clientHeader=forwarded >/dev/null 2>&1; then exit 1; fi
for bad in limits.maxPendingHandshakes=0 limits.handshakeTimeoutSeconds=301 portal.limits.maxBodyBytes=0 portal.limits.bodyTimeoutSeconds=3601; do
  if helm template bad "$chart" -f deploy/portal-values.yaml --set "$bad" >/dev/null 2>&1; then exit 1; fi
done
python3 tests/render.py
if helm template bad "$chart" --set postgresql.mode=external >/dev/null 2>&1; then exit 1; fi
# Ship the tested revision in main artifacts, even before a stable tag exists.
if [[ "${GITHUB_EVENT_NAME:-}" == push && "${GITHUB_REF:-}" == refs/heads/main ]]; then
  [[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
  stage=$(mktemp -d)
  cp -R "$chart" "$stage/hashserv-rs"
  sed -i -E 's/^  tag: .*/  tag: "sha-'"$GITHUB_SHA"'"/' "$stage/hashserv-rs/values.yaml"
  helm package "$stage/hashserv-rs" -d target
  helm show values target/hashserv-rs-*.tgz | grep -Fx '  tag: "sha-'"$GITHUB_SHA"'"'
  rm -r "$stage"
else
  helm package "$chart" -d target
fi
if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
  docker load -i target/hashserv-rs.tar
else
  bash tests/container.sh
fi
image_args=(--set image.repository=hashserv-rs,image.tag=ci,image.pullPolicy=Never)
if ! command -v kind >/dev/null; then
  curl --fail --location --silent --show-error https://kind.sigs.k8s.io/dl/v0.30.0/kind-linux-amd64 -o /tmp/kind
  chmod +x /tmp/kind
  export PATH="/tmp:$PATH"
fi
export KUBECONFIG="$(mktemp)"
kind create cluster --name hs-ci --wait 120s
trap 'kind delete cluster --name hs-ci; rm -f "$KUBECONFIG"' EXIT
kind load docker-image hashserv-rs:ci --name hs-ci
kubectl create secret generic hashserv-database \
  --from-literal=postgres-password="$(openssl rand -hex 24)" \
  --from-literal=writer-password="$(openssl rand -hex 24)" \
  --from-literal=reader-password="$(openssl rand -hex 24)" \
  --from-literal=portal-password="$(openssl rand -hex 24)"
export CI_ADMIN="$(openssl rand -hex 32)"
kubectl create secret generic bootstrap --from-literal=admin-user=operator --from-literal=admin-password="$CI_ADMIN"
diagnose() {
  kubectl get pods,pvc,svc
  kubectl get events --sort-by=.lastTimestamp | tail -30
  kubectl logs -l app.kubernetes.io/name=hashserv-rs --all-containers --tail=10 --prefix || true
}
helm install local "$chart" "${image_args[@]}" --set writer.bootstrapSecret=bootstrap --wait --timeout 4m || { diagnose; exit 1; }
# Second release connects to a database outside that release.
helm install remote "$chart" "${image_args[@]}" -f deploy/single-values.yaml --set postgresql.mode=external,postgresql.external.host=local-hashserv-postgres,postgresql.external.sslmode=disable --wait --timeout 3m || { diagnose; exit 1; }
test "$(kubectl get statefulset -o name | wc -l)" -eq 1
test "$(kubectl get pvc -o name | wc -l)" -eq 1
python3 tests/cluster.py
# Query with the actual portal database role. Only aggregate rows are visible.
kubectl exec local-hashserv-postgres-0 -- sh -ec '
  export PGPASSWORD="$PORTAL_PASSWORD"
  psql -h 127.0.0.1 -U hashserv_portal -d hashserv -v ON_ERROR_STOP=1 -c "SELECT * FROM hs_hash_stats"
  psql -h 127.0.0.1 -U hashserv_portal -d hashserv -v ON_ERROR_STOP=1 -c "
    BEGIN;
    SELECT count(subject) FROM hs_audit;
    SELECT changes FROM hs_lifecycle LIMIT 1;
    SELECT events FROM hs_audit_rollup LIMIT 1;
    DELETE FROM hs_write_tokens WHERE false;
    DELETE FROM hs_devices WHERE false;
    ROLLBACK;"
  if psql -h 127.0.0.1 -U hashserv_portal -d hashserv -c "DELETE FROM hs_audit WHERE false" 2>/dev/null; then exit 1; fi
  if psql -h 127.0.0.1 -U hashserv_portal -d hashserv -c "SELECT * FROM unihashes_v3 LIMIT 1" 2>/dev/null; then exit 1; fi
'
helm uninstall remote local
