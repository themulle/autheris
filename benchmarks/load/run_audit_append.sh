#!/usr/bin/env bash
# Audited-write benchmark (issue #1855): starts a fresh PostgreSQL and SQL Server container, runs the `audit-append` mode of
# Autheris.Benchmarks against them and removes the containers again (only the ones this script created).
#
# Usage: run_audit_append.sh [benchmark arguments...]
#   e.g. run_audit_append.sh --engine both --scenario both --replicas 1,3 --writers 1,8,32 --business-ms 0,20 --seconds 10
# Environment:
#   CONTAINER_CLI   docker or podman (default: podman if present, else docker)
#   BENCH_DB_HOST   host under which published container ports are reachable (default 127.0.0.1;
#                   169.254.1.2 inside a pasta-networked dev container)
#   BENCH_BIND      host address the container ports are published on (default 127.0.0.1; 0.0.0.0 for pasta networking)
#   AUTHERIS_BENCH_POSTGRES / AUTHERIS_BENCH_SQLSERVER  use existing servers instead of starting containers
#   BENCH_NO_BUILD=1  run the already built Release benchmark binary (dotnet run --no-build)
#   BENCH_DLL         run this prebuilt Autheris.Benchmarks.dll instead (e.g. a copy built from the base commit, for before/after)
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/../.." && pwd)"
CLI="${CONTAINER_CLI:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}"
HOST="${BENCH_DB_HOST:-127.0.0.1}"
BIND="${BENCH_BIND:-127.0.0.1}"
# Same pinned images as the integration tests (tests/Autheris.Tests.Common/TestImages.cs).
PG_IMAGE="postgres:16-alpine@sha256:f377d590e5474681d4d7838635031a2b50647923b7abfa803ce9b5ff35d5c663"
MSSQL_IMAGE="mcr.microsoft.com/mssql/server:2022-CU14-ubuntu-22.04@sha256:c1aa8afe9b06eab64c9774a4802dcd032205d1be785b1fd51e1c0151e7586b74"
SUFFIX="$(date +%s)-$$"
PG_NAME="autheris-audit-bench-pg-$SUFFIX"
MSSQL_NAME="autheris-audit-bench-mssql-$SUFFIX"
PASSWORD="Bench_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')!"
CREATED=()

cleanup() {
  local c
  for c in "${CREATED[@]:-}"; do
    [ -n "$c" ] && "$CLI" rm -f "$c" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

port_of() { "$CLI" port "$1" "$2" | head -1 | sed 's/.*://'; }

if [ -z "${AUTHERIS_BENCH_POSTGRES:-}" ]; then
  "$CLI" run -d --name "$PG_NAME" -e POSTGRES_PASSWORD="$PASSWORD" -p "$BIND::5432" "$PG_IMAGE" >/dev/null
  CREATED+=("$PG_NAME")
  for _ in $(seq 1 60); do "$CLI" exec "$PG_NAME" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
  sleep 2
  export AUTHERIS_BENCH_POSTGRES="Host=$HOST;Port=$(port_of "$PG_NAME" 5432);Username=postgres;Password=$PASSWORD;Database=postgres"
fi

if [ -z "${AUTHERIS_BENCH_SQLSERVER:-}" ]; then
  "$CLI" run -d --name "$MSSQL_NAME" -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="$PASSWORD" -e MSSQL_MEMORY_LIMIT_MB=2048 \
    -p "$BIND::1433" "$MSSQL_IMAGE" >/dev/null
  CREATED+=("$MSSQL_NAME")
  for _ in $(seq 1 120); do
    "$CLI" logs "$MSSQL_NAME" 2>&1 | grep -q "SQL Server is now ready for client connections" && break
    sleep 1
  done
  sleep 5
  export AUTHERIS_BENCH_SQLSERVER="Server=$HOST,$(port_of "$MSSQL_NAME" 1433);User ID=sa;Password=$PASSWORD;TrustServerCertificate=True;Encrypt=False"
fi

if [ -n "${BENCH_DLL:-}" ]; then
  dotnet "$BENCH_DLL" audit-append "$@"
  exit $?
fi

NO_BUILD=()
[ "${BENCH_NO_BUILD:-0}" = "1" ] && NO_BUILD=(--no-build)
dotnet run -c Release "${NO_BUILD[@]}" --project "$REPO_ROOT/benchmarks/Autheris.Benchmarks/Autheris.Benchmarks.csproj" -- audit-append "$@"
