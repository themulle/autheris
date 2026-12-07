#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Boots the root docker-compose stack (docker-compose.yml + docker-compose.dev.yml) with the locally built gateway image and
# proves /health/ready answers 200 on the loopback port.
#
# Runs on GitHub Actions (job compose-smoke); needs docker compose, openssl and curl, and the image autheris:compose-smoke.
# The override file only swaps the gateway image. The database password is generated per run and never printed. The stack is
# always removed with its volumes on exit. Nothing is pushed.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

PROJECT='autheris-compose-smoke'
SERVICE='gql-gateway'
IMAGE="${COMPOSE_SMOKE_IMAGE:-autheris:compose-smoke}"
READY_URL='http://127.0.0.1:8080/health/ready'
WAIT_TIMEOUT=300
READY_DEADLINE_SECONDS=120

for tool in docker openssl curl mktemp; do
  command -v "${tool}" >/dev/null 2>&1 || { echo "Error: ${tool} is required" >&2; exit 1; }
done

WORK="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/compose-smoke.XXXXXX")"
OVERRIDE="${WORK}/docker-compose.smoke.yml"
AUTHERIS_DEV_PG_PASSWORD="$(openssl rand -hex 24)"
export AUTHERIS_DEV_PG_PASSWORD

compose() {
  docker compose -p "${PROJECT}" -f docker-compose.yml -f docker-compose.dev.yml -f "${OVERRIDE}" "$@"
}

cleanup() {
  rc=$?
  if [ "${rc}" -ne 0 ]; then
    echo "Error: compose smoke test failed (exit ${rc}); service logs follow." >&2
    compose logs --no-color --tail 200 >&2 || true
  fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "${WORK}"
  exit "${rc}"
}
trap cleanup EXIT

cat > "${OVERRIDE}" <<YAML
services:
  ${SERVICE}:
    image: ${IMAGE}
YAML

echo "==> Starting the compose stack"
compose up -d --wait --wait-timeout "${WAIT_TIMEOUT}"

echo "==> Waiting for ${READY_URL}"
deadline=$((SECONDS + READY_DEADLINE_SECONDS))
while true; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${READY_URL}" || true)"
  if [ "${code}" = "200" ]; then
    echo "Ready (HTTP 200)"
    break
  fi
  if [ "${SECONDS}" -ge "${deadline}" ]; then
    echo "Error: ${READY_URL} did not return 200 within ${READY_DEADLINE_SECONDS}s (last status: ${code})" >&2
    exit 1
  fi
  sleep 3
done
