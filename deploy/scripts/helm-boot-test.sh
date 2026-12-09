#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Boots the Autheris Helm chart with the production values in a throwaway kind cluster and proves the pod becomes Ready,
# survives a rollout restart (audit anchor on a persistent volume claim) and answers /health/ready.
#
# Runs on GitHub Actions (job helm-boot); needs docker, kubectl, helm, openssl, curl and a published gateway in dist/publish.
# All keys and the TLS CA are generated per run and never printed. Secret values are never dumped on failure (pod
# descriptions, events and logs only).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CHART="${REPO_ROOT}/deploy/helm/autheris"
cd "${REPO_ROOT}"

KIND_VERSION='v0.33.0'
# sha256 of kind-linux-amd64 of the release above (release asset digest, identical to the published kind-linux-amd64.sha256sum).
KIND_SHA256='aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d'
# Node image published in the notes of the kind release above.
KIND_NODE_IMAGE='kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5'
PG_IMAGE='docker.io/library/postgres:16-alpine@sha256:f377d590e5474681d4d7838635031a2b50647923b7abfa803ce9b5ff35d5c663'

CLUSTER='autheris-helm-boot'
NS='autheris'
RELEASE='autheris'
IMAGE_REPO='autheris'
IMAGE_TAG='helm-boot'
PG_SERVICE='autheris-pg'
PVC_NAME='autheris-audit'
LOCAL_PORT=18080

WORK="$(mktemp -d)"
KIND_BIN="${WORK}/bin/kind"
CLUSTER_CREATED=false

dump_diagnostics() {
  # Only descriptions, events and logs: never Secrets or rendered release values.
  echo "--- pods ---" >&2
  kubectl -n "${NS}" get pods -o wide >&2 2>&1 || true
  echo "--- describe pods ---" >&2
  kubectl -n "${NS}" describe pods >&2 2>&1 || true
  echo "--- events ---" >&2
  kubectl -n "${NS}" get events --sort-by=.lastTimestamp >&2 2>&1 || true
  echo "--- gateway logs ---" >&2
  kubectl -n "${NS}" logs -l app.kubernetes.io/name=autheris --all-containers --tail=200 --prefix >&2 2>&1 || true
  echo "--- governance migration logs ---" >&2
  kubectl -n "${NS}" logs -l app.kubernetes.io/component=governance-migration --all-containers --tail=200 --prefix >&2 2>&1 || true
  echo "--- postgres logs ---" >&2
  kubectl -n "${NS}" logs "deployment/${PG_SERVICE}" --tail=50 >&2 2>&1 || true
  echo "--- persistent volume claims ---" >&2
  kubectl -n "${NS}" get pvc >&2 2>&1 || true
}

cleanup() {
  local rc=$?
  set +e
  if [ "${rc}" -ne 0 ] && [ "${CLUSTER_CREATED}" = "true" ]; then
    echo "Error: Helm boot test failed (exit ${rc}); diagnostics follow." >&2
    dump_diagnostics
  fi
  if [ "${CLUSTER_CREATED}" = "true" ]; then
    "${KIND_BIN}" delete cluster --name "${CLUSTER}" >/dev/null 2>&1
  fi
  rm -rf "${WORK}"
  exit "${rc}"
}
trap cleanup EXIT

for tool in docker kubectl helm openssl curl sha256sum; do
  command -v "${tool}" >/dev/null 2>&1 || { echo "Error: ${tool} is required" >&2; exit 1; }
done
[ -f "${REPO_ROOT}/dist/publish/Autheris.Api.dll" ] || {
  echo "Error: dist/publish/Autheris.Api.dll is missing; publish src/Autheris.Api (Release, -p:AutherisIncludeTestAuth=false -o dist/publish) first" >&2
  exit 1
}

echo "==> Installing kind ${KIND_VERSION} (sha256 verified)"
mkdir -p "${WORK}/bin"
curl -fsSL -o "${KIND_BIN}" "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/kind-linux-amd64"
echo "${KIND_SHA256}  ${KIND_BIN}" | sha256sum -c -
chmod 0755 "${KIND_BIN}"

echo "==> Building the gateway image"
docker build -f Dockerfile -t "${IMAGE_REPO}:${IMAGE_TAG}" .

echo "==> Creating the kind cluster"
"${KIND_BIN}" create cluster --name "${CLUSTER}" --image "${KIND_NODE_IMAGE}" --wait 180s
CLUSTER_CREATED=true
"${KIND_BIN}" load docker-image "${IMAGE_REPO}:${IMAGE_TAG}" --name "${CLUSTER}"
kubectl create namespace "${NS}"

echo "==> Generating a throwaway TLS CA, server certificate and per-run keys"
set +x
umask 077
TLS_DIR="${WORK}/tls"
mkdir -p "${TLS_DIR}"
(
  cd "${TLS_DIR}"
  openssl genrsa -out ca.key 2048 2>/dev/null
  openssl req -x509 -new -key ca.key -sha256 -days 1 -subj "/CN=autheris-helm-boot-ca" -out ca.crt
  openssl genrsa -out server.key 2048 2>/dev/null
  openssl req -new -key server.key -subj "/CN=${PG_SERVICE}" -out server.csr
  printf 'subjectAltName=DNS:%s,DNS:%s.%s.svc\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "${PG_SERVICE}" "${PG_SERVICE}" "${NS}" > server.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 1 -extfile server.ext -out server.crt 2>/dev/null
  rm -f ca.key ca.srl server.csr server.ext
)
KEY_DIR="${WORK}/keys"
mkdir -p "${KEY_DIR}"
openssl rand -hex 32 | tr -d '\n' > "${KEY_DIR}/hmac"
openssl rand -hex 32 | tr -d '\n' > "${KEY_DIR}/bulk"
openssl rand -hex 32 | tr -d '\n' > "${KEY_DIR}/forward-auth"
openssl rand -hex 24 | tr -d '\n' > "${KEY_DIR}/pg-password"
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt > "${KEY_DIR}/grant"
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt > "${KEY_DIR}/anchor-signer"
PG_PASSWORD="$(cat "${KEY_DIR}/pg-password")"
CONNECTION_STRING="Host=${PG_SERVICE};Port=5432;Database=governancedb;Username=autheris;Password=${PG_PASSWORD};SSL Mode=VerifyFull;Root Certificate=/etc/autheris/db-ca/ca.crt"

kubectl -n "${NS}" create secret generic pg-credentials --from-file=password="${KEY_DIR}/pg-password" >/dev/null
kubectl -n "${NS}" create secret generic pg-tls --from-file=server.crt="${TLS_DIR}/server.crt" --from-file=server.key="${TLS_DIR}/server.key" >/dev/null
kubectl -n "${NS}" create configmap db-ca --from-file=ca.crt="${TLS_DIR}/ca.crt" >/dev/null
# Runtime and migration credentials live under distinct keys (the chart requires separate DDL credentials for the migration job).
kubectl -n "${NS}" create secret generic autheris-db-secrets \
  --from-literal=connectionString="${CONNECTION_STRING}" \
  --from-literal=migrationConnectionString="${CONNECTION_STRING}" >/dev/null
kubectl -n "${NS}" create secret generic autheris-security-secrets --from-file=hmacKey="${KEY_DIR}/hmac" >/dev/null
kubectl -n "${NS}" create secret generic autheris-bulk-secret --from-file=bulkStreamSigningKey="${KEY_DIR}/bulk" >/dev/null
kubectl -n "${NS}" create secret generic autheris-grant-secret --from-file=grantRecordsSigningKey="${KEY_DIR}/grant" >/dev/null
kubectl -n "${NS}" create secret generic autheris-anchor-secret --from-file=signerKey="${KEY_DIR}/anchor-signer" >/dev/null
kubectl -n "${NS}" create secret generic autheris-forward-auth-secret --from-file=sharedSecret="${KEY_DIR}/forward-auth" >/dev/null
unset PG_PASSWORD CONNECTION_STRING
rm -rf "${KEY_DIR}"

echo "==> Deploying PostgreSQL with TLS and the audit anchor volume claim"
kubectl -n "${NS}" apply -f - <<EOF >/dev/null
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${PG_SERVICE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ${PG_SERVICE}
  template:
    metadata:
      labels:
        app: ${PG_SERVICE}
    spec:
      containers:
        - name: postgres
          image: ${PG_IMAGE}
          command: ["sh", "-c"]
          args:
            - |
              set -e
              mkdir -p /tls
              cp /tls-src/server.crt /tls-src/server.key /tls/
              chown postgres:postgres /tls/server.crt /tls/server.key
              chmod 0600 /tls/server.key
              exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key
          env:
            - name: POSTGRES_USER
              value: autheris
            - name: POSTGRES_DB
              value: governancedb
            - name: POSTGRES_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: pg-credentials
                  key: password
          ports:
            - containerPort: 5432
          readinessProbe:
            exec:
              command: ["pg_isready", "-h", "127.0.0.1", "-U", "autheris", "-d", "governancedb"]
            periodSeconds: 2
            failureThreshold: 60
          volumeMounts:
            - name: tls-src
              mountPath: /tls-src
              readOnly: true
      volumes:
        - name: tls-src
          secret:
            secretName: pg-tls
---
apiVersion: v1
kind: Service
metadata:
  name: ${PG_SERVICE}
spec:
  selector:
    app: ${PG_SERVICE}
  ports:
    - port: 5432
      targetPort: 5432
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${PVC_NAME}
spec:
  accessModes: ["ReadWriteOnce"]
  resources:
    requests:
      storage: 100Mi
EOF
kubectl -n "${NS}" rollout status "deployment/${PG_SERVICE}" --timeout=180s
# The entrypoint restarts the server once after initdb; let it settle on the TCP socket with TLS.
sleep 3

echo "==> Writing the CI values overlay (names only, no key material)"
# Keeps gateway.production.enforceRequiredSettings=true and values.production.yaml; only switches off what kind cannot satisfy
# (autoscaling, disruption budget, zone spread, Prometheus CRDs, ingress, NetworkPolicy, Redis) and wires the CI Secrets.
cat > "${WORK}/ci-values.yaml" <<'EOF'
replicaCount: 1
image:
  repository: autheris
  tag: helm-boot
  pullPolicy: Never
  requireDigest: false
autoscaling:
  enabled: false
podDisruptionBudget:
  enabled: false
topologySpreadConstraints:
  enabled: false
monitoring:
  serviceMonitor:
    enabled: false
  prometheusRule:
    enabled: false
networkPolicy:
  enabled: false
ingress:
  enabled: false
resources:
  limits:
    cpu: 2000m
    memory: 2048Mi
  requests:
    cpu: 250m
    memory: 512Mi
governanceMigrationJob:
  enabled: true
extraVolumes:
  - name: db-ca
    configMap:
      name: db-ca
extraVolumeMounts:
  - name: db-ca
    mountPath: /etc/autheris/db-ca
    readOnly: true
gateway:
  production:
    enforceRequiredSettings: true
  # single replica on kind: no ReadWriteMany claim, the per-process key ring only produces a startup warning
  dataProtection:
    existingClaim: ""
  allowedHosts:
    - localhost
    - 127.0.0.1
  redis:
    enabled: false
  tenancy:
    defaultTenantId: helm-boot
  security:
    hmacSecretExistingSecret: autheris-security-secrets
    bulkStreamSigningKey:
      existingSecret: autheris-bulk-secret
    grantRecordsSigningKey:
      existingSecret: autheris-grant-secret
  audit:
    anchor:
      signerKey:
        existingSecret: autheris-anchor-secret
      persistentVolumeClaim:
        existingClaim: autheris-audit
  authentication:
    forwardAuth:
      enabled: true
      trustedProxies:
        - 127.0.0.1
      trustedNetworks:
        - 10.0.0.0/8
      sharedSecret:
        existingSecret: autheris-forward-auth-secret
    realms:
      proxy:
        kind: ForwardAuth
        fixedTenantId: helm-boot
EOF

probe_ready() {
  local pf_log="${WORK}/port-forward.log" ok=0 code pf
  kubectl -n "${NS}" port-forward "svc/${RELEASE}" "${LOCAL_PORT}:5000" >"${pf_log}" 2>&1 &
  pf=$!
  for _ in $(seq 1 60); do
    code="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${LOCAL_PORT}/health/ready" 2>/dev/null || true)"
    if [ "${code}" = "200" ]; then
      ok=1
      break
    fi
    sleep 2
  done
  kill "${pf}" 2>/dev/null || true
  wait "${pf}" 2>/dev/null || true
  if [ "${ok}" != "1" ]; then
    echo "Error: /health/ready did not return 200 (last status ${code:-none})" >&2
    return 1
  fi
}

echo "==> helm install (production values + CI overlay)"
helm install "${RELEASE}" "${CHART}" --namespace "${NS}" \
  -f "${CHART}/values.production.yaml" -f "${WORK}/ci-values.yaml" \
  --wait --timeout 8m
kubectl -n "${NS}" rollout status "deployment/${RELEASE}" --timeout=120s
probe_ready
echo "==> Gateway is Ready and /health/ready returns 200"

PVC_UID_BEFORE="$(kubectl -n "${NS}" get pvc "${PVC_NAME}" -o jsonpath='{.metadata.uid}')"
[ "$(kubectl -n "${NS}" get pvc "${PVC_NAME}" -o jsonpath='{.status.phase}')" = "Bound" ] || { echo "Error: audit anchor claim is not Bound" >&2; exit 1; }

echo "==> Rollout restart (the audit anchor must survive a pod restart)"
kubectl -n "${NS}" rollout restart "deployment/${RELEASE}"
kubectl -n "${NS}" rollout status "deployment/${RELEASE}" --timeout=300s
probe_ready

PVC_UID_AFTER="$(kubectl -n "${NS}" get pvc "${PVC_NAME}" -o jsonpath='{.metadata.uid}')"
PVC_PHASE_AFTER="$(kubectl -n "${NS}" get pvc "${PVC_NAME}" -o jsonpath='{.status.phase}')"
if [ "${PVC_UID_BEFORE}" != "${PVC_UID_AFTER}" ] || [ "${PVC_PHASE_AFTER}" != "Bound" ]; then
  echo "Error: audit anchor claim changed or is not Bound after the restart" >&2
  exit 1
fi

echo "OK: Helm chart boots with enforced production settings, becomes Ready again after a rollout restart and keeps the audit anchor claim."
