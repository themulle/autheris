#!/usr/bin/env bash
# ==============================================================================
# Governed-query latency benchmark.
# Starts the production image against a PostgreSQL sidecar, seeds a catalog of
# about 5,000 generated tables and a consent grant with a row filter and a column
# mask, proves the measured SELECT is governed, then measures warm POST /api/v1/sql
# latency (P50/P99 from raw samples). Writes
# benchmarks/results/governed-query-<date>-<sha>.json only after every check
# passed; on any failure no result file exists and the gate fails closed.
#
# The Authentication Mode=Both setup (BasicAuth seeding admin plus ForwardAuth
# caller) exists only inside this throwaway benchmark instance.
#
# Usage: governed-query.sh [--allow-dirty] [--quick] [--requests N] [--warmup N]
# ==============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_DIR="$ROOT/benchmarks/scripts"
# shellcheck source=benchmarks/scripts/governed-query-lib.sh
. "$SCRIPT_DIR/governed-query-lib.sh"

ALLOW_DIRTY=false
WARMUP=200
REQUESTS=2000
MIN_REQUESTS=1000
PORT=18081
SUBNET="192.168.250.0/24"
CATALOG_TABLES=5000
FILLER_TABLES=$((CATALOG_TABLES - 1))
GROUP_SID="S-1-5-21-1586-1586-1586-2001"
ADMIN_SID="S-1-5-21-1586-1586-1586-1001"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --allow-dirty) ALLOW_DIRTY=true; shift ;;
    --quick) WARMUP=50; REQUESTS=1000; shift ;;
    --requests)
      [ "$#" -ge 2 ] || { echo "Error: --requests needs a number." >&2; exit 1; }
      REQUESTS="$2"; shift 2 ;;
    --warmup)
      [ "$#" -ge 2 ] || { echo "Error: --warmup needs a number." >&2; exit 1; }
      WARMUP="$2"; shift 2 ;;
    *) echo "Error: unknown argument: $1" >&2; exit 1 ;;
  esac
done

# Arguments are validated before the container engine is touched.
case "$REQUESTS" in ''|*[!0-9]*) echo "Error: --requests must be a positive integer." >&2; exit 1 ;; esac
case "$WARMUP" in ''|*[!0-9]*) echo "Error: --warmup must be a non-negative integer." >&2; exit 1 ;; esac
if [ "$REQUESTS" -lt "$MIN_REQUESTS" ]; then
  echo "Error: --requests must be at least $MIN_REQUESTS (a P99 needs enough samples); got $REQUESTS." >&2
  exit 1
fi

if [ "$ALLOW_DIRTY" != "true" ]; then
  if ! git -C "$ROOT" diff --quiet || ! git -C "$ROOT" diff --cached --quiet; then
    echo "Error: working directory has uncommitted changes. Commit or stash them before measuring, or pass --allow-dirty." >&2
    exit 1
  fi
fi

CONTAINER_ENGINE="${CONTAINER_ENGINE:-}"
if [ -z "$CONTAINER_ENGINE" ]; then
  if command -v podman >/dev/null 2>&1; then
    CONTAINER_ENGINE="podman"
  elif command -v docker >/dev/null 2>&1; then
    CONTAINER_ENGINE="docker"
  else
    echo "Error: neither podman nor docker found on system." >&2
    exit 1
  fi
fi

cd "$ROOT"
DATE="$(date -u +%Y-%m-%d)"
SHA="$(git rev-parse --short=7 HEAD)"
OUT_DIR="$ROOT/benchmarks/results"
OUT_FILE="$OUT_DIR/governed-query-$DATE-$SHA.json"
mkdir -p "$OUT_DIR"
rm -f "$OUT_FILE"

echo "=== Autheris Governed-Query Latency Measurement ==="
echo "Date: $DATE | Git SHA: $SHA | Engine: $CONTAINER_ENGINE | Warm-up: $WARMUP | Requests: $REQUESTS"

# ---------------------------------------------------------------- secrets and work directory
RUN_ID="$$"
NET_NAME="gq-net-$RUN_ID"
PG_NAME="gq-pg-$RUN_ID"
DATA_VOL="gq-data-$RUN_ID"
APP_NAME="gq-app-$RUN_ID"
PG_IMAGE='docker.io/library/postgres:18-alpine@sha256:b6972e1115a4ff8eba5d7f7d19184926d1e16d7d1136ae1e1a7ebf286da0f015'
WORK_DIR="$(mktemp -d)"
chmod 0700 "$WORK_DIR"
TLS_DIR="$WORK_DIR/tls"
mkdir -p "$TLS_DIR"
SECRETS_FILE="$WORK_DIR/secrets.txt"
( umask 077; : > "$SECRETS_FILE" )

NET_CREATED=false
PG_STARTED=false
VOL_CREATED=false
APP_STARTED=false

cleanup() {
  if [ "$APP_STARTED" = "true" ]; then
    $CONTAINER_ENGINE rm -f "$APP_NAME" >/dev/null 2>&1 || true
  fi
  if [ "$PG_STARTED" = "true" ]; then
    $CONTAINER_ENGINE rm -f "$PG_NAME" >/dev/null 2>&1 || true
  fi
  if [ "$VOL_CREATED" = "true" ]; then
    $CONTAINER_ENGINE volume rm -f "$DATA_VOL" >/dev/null 2>&1 || true
  fi
  if [ "$NET_CREATED" = "true" ]; then
    $CONTAINER_ENGINE network rm "$NET_NAME" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# register_secret <value>: remember every line for log redaction and mask it in GitHub Actions before first use.
register_secret() {
  local line
  while IFS= read -r line; do
    case "$line" in -----*) continue ;; esac
    [ -n "$line" ] || continue
    printf '%s\n' "$line" >> "$SECRETS_FILE"
    if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
      echo "::add-mask::$line"
    fi
  done <<< "$1"
}

# Secrets are random per run, reach containers only through exported variables passed as `-e NAME` (no value on any command line).
PG_PASSWORD="$(openssl rand -hex 24)"
BENCH_PASSWORD="$(openssl rand -hex 24)"
ADMIN_PASSWORD="$(openssl rand -hex 24)"
FORWARD_SECRET="$(openssl rand -hex 32)"
HMAC_KEY="$(openssl rand -hex 32)"
BULK_KEY="$(openssl rand -hex 32)"
GRANT_KEY="$(openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt)"
for secret in "$PG_PASSWORD" "$BENCH_PASSWORD" "$ADMIN_PASSWORD" "$FORWARD_SECRET" "$HMAC_KEY" "$BULK_KEY" "$GRANT_KEY"; do
  register_secret "$secret"
done

dump_logs() {
  echo "--- app container logs ---" >&2
  { $CONTAINER_ENGINE logs "${1:-$APP_NAME}" 2>&1 || true; } | gq_redact "$SECRETS_FILE" >&2
  echo "--- postgres sidecar logs ---" >&2
  { $CONTAINER_ENGINE logs "$PG_NAME" 2>&1 || true; } | gq_redact "$SECRETS_FILE" >&2
}

fail() {
  echo "Error: $*" >&2
  dump_logs
  exit 1
}

# http_fail <message> <status> <bodyFile>: print the redacted status and problem body of the failed answer, then fail.
http_fail() {
  echo "Error: $1" >&2
  gq_describe_failure "$2" "$3" "$SECRETS_FILE" >&2
  local trace=""
  [ -s "$3" ] && trace="$(jq -r '(.traceId // .trace_id // "") | tostring' "$3" 2>/dev/null || true)"
  dump_logs_for_trace "$trace"
  exit 1
}

# dump_logs_for_trace <traceId>: the console logger can lag behind the request, so wait (max 60 s) until a line with the trace id shows up,
# then print only the bounded excerpt of the redacted log (secrets are redacted before anything is filtered or printed).
dump_logs_for_trace() {
  local trace="$1" log="$WORK_DIR/app-log.txt" waited=0
  while :; do
    { $CONTAINER_ENGINE logs "$APP_NAME" 2>&1 || true; } | gq_redact "$SECRETS_FILE" > "$log"
    if [ -z "$trace" ] || grep -qF -- "$trace" "$log" || [ "$waited" -ge 60 ]; then
      break
    fi
    sleep 2
    waited=$((waited + 2))
  done
  echo "--- app container logs (excerpt) ---" >&2
  gq_log_excerpt "$log" "$trace" >&2
  echo "--- postgres sidecar logs ---" >&2
  { $CONTAINER_ENGINE logs "$PG_NAME" 2>&1 || true; } | gq_redact "$SECRETS_FILE" | tail -n 50 >&2
}

# ---------------------------------------------------------------- publish and image (same build as footprint.sh)
if [ ! -f "$ROOT/dist/publish/Autheris.Api.dll" ]; then
  echo "Publishing Autheris.Api (Release, no test auth)..."
  dotnet publish "$ROOT/src/Autheris.Api/Autheris.Api.csproj" \
    -c Release \
    -p:AutherisIncludeTestAuth=false \
    -o "$ROOT/dist/publish"
fi
mkdir -p "$ROOT/dist/modules"
echo "Building benchmark container image (autheris:measure)..."
$CONTAINER_ENGINE build -f Dockerfile -t autheris:measure .

# ---------------------------------------------------------------- network, volume, TLS, PostgreSQL sidecar
echo "Starting PostgreSQL sidecar with verified TLS..."
(
  cd "$TLS_DIR"
  openssl genrsa -out ca.key 2048 2>/dev/null
  openssl req -x509 -new -key ca.key -sha256 -days 1 -subj "/CN=autheris-governed-query-ca" -out ca.crt
  openssl genrsa -out server.key 2048 2>/dev/null
  openssl req -new -key server.key -subj "/CN=$PG_NAME" -out server.csr
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$PG_NAME" > server.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days 1 -extfile server.ext -out server.crt 2>/dev/null
  rm -f ca.key ca.srl server.csr server.ext
  chmod 0644 ca.crt server.crt server.key
)
chmod 0755 "$TLS_DIR"

# The subnet is fixed so it can be the only trusted ForwardAuth network; the published port is loopback only.
$CONTAINER_ENGINE network create --subnet "$SUBNET" "$NET_NAME" >/dev/null
NET_CREATED=true
$CONTAINER_ENGINE volume create "$DATA_VOL" >/dev/null
VOL_CREATED=true

export POSTGRES_PASSWORD="$PG_PASSWORD"
PG_STARTED=true
$CONTAINER_ENGINE run -d --name "$PG_NAME" --network "$NET_NAME" \
  -e POSTGRES_USER=gq -e POSTGRES_DB=governancedb -e POSTGRES_PASSWORD \
  -v "$TLS_DIR:/tls-src:ro,z" \
  --entrypoint sh "$PG_IMAGE" -c '
    set -e
    mkdir -p /tls
    cp /tls-src/server.crt /tls-src/server.key /tls/
    chown postgres:postgres /tls/server.crt /tls/server.key
    chmod 0600 /tls/server.key
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key' >/dev/null

PG_READY=false
for _ in $(seq 1 60); do
  if $CONTAINER_ENGINE exec "$PG_NAME" pg_isready -h 127.0.0.1 -U gq -d governancedb -q >/dev/null 2>&1; then
    PG_READY=true
    break
  fi
  sleep 1
done
[ "$PG_READY" = "true" ] || fail "PostgreSQL sidecar did not become ready within 60 seconds"
sleep 2

# ---------------------------------------------------------------- source database fixture (generated, never checked in)
echo "Seeding source database (1 target table + $FILLER_TABLES filler tables)..."
psql_pg() { $CONTAINER_ENGINE exec -i "$PG_NAME" psql -h 127.0.0.1 -U gq -v ON_ERROR_STOP=1 -q "$@"; }
printf "CREATE DATABASE benchdata;\nCREATE ROLE bench_reader LOGIN PASSWORD '%s';\n" "$BENCH_PASSWORD" | psql_pg -d governancedb >/dev/null \
  || fail "creating the source database failed"
# One statement per transaction (\gexec): thousands of CREATE TABLE in one transaction would exhaust the lock table.
psql_pg -d benchdata >/dev/null <<SQL || fail "seeding the source database failed"
SET synchronous_commit = off;
SELECT format('CREATE TABLE public.%I (id integer PRIMARY KEY, label text, value numeric(12,2))', 't' || lpad(i::text, 4, '0'))
  FROM generate_series(1, $FILLER_TABLES) AS i \\gexec
CREATE TABLE public.gq_orders (id integer PRIMARY KEY, region text, email text, amount numeric(10,2));
INSERT INTO public.gq_orders
  SELECT g, CASE WHEN g % 2 = 1 THEN 'EU' ELSE 'US' END, 'customer' || g || '@example.com', (g * 1.5)::numeric(10,2)
  FROM generate_series(1, $GQ_SOURCE_ROWS) AS g;
GRANT USAGE ON SCHEMA public TO bench_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO bench_reader;
SQL
ACTUAL_TABLES="$(psql_pg -d benchdata -At -c "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'" </dev/null)"
[ "$ACTUAL_TABLES" = "$CATALOG_TABLES" ] || fail "expected $CATALOG_TABLES source tables, found $ACTUAL_TABLES"

# ---------------------------------------------------------------- gateway configuration
echo "Hashing the seeding admin password..."
ADMIN_HASH="$(printf '%s\n' "$ADMIN_PASSWORD" | $CONTAINER_ENGINE run --rm -i autheris:measure hash-password | sed -n 's/^Hash:[[:space:]]*//p')"
case "$ADMIN_HASH" in '$pbkdf2$'*) ;; *) fail "hash-password did not return a PBKDF2 hash" ;; esac
register_secret "$ADMIN_HASH"

export GQ_HMAC_KEY="$HMAC_KEY"
export Gateway__RestApi__BulkStream__SigningKey="$BULK_KEY"
export Gateway__Authentication__ForwardAuth__SharedSecret="$FORWARD_SECRET"
export Gateway__Governance__GrantRecords__SigningKey="$GRANT_KEY"
export Gateway__GovernanceDb__ConnectionString="Host=$PG_NAME;Port=5432;Database=governancedb;Username=gq;Password=$PG_PASSWORD;SSL Mode=VerifyFull;Root Certificate=/tls/ca.crt"
export Gateway__DataSources__Connections__bench__ConnectionString="Host=$PG_NAME;Port=5432;Database=benchdata;Username=bench_reader;SSL Mode=VerifyFull;Root Certificate=/tls/ca.crt"
export Gateway__Authentication__BasicAuth__Users__0__Password="$ADMIN_HASH"
# Outside Development the data source password comes from a vault reference; a plain reference name resolves from the environment variable of that name.
export GQ_BENCH_PASSWORD="$BENCH_PASSWORD"
register_secret "$Gateway__GovernanceDb__ConnectionString"

RUN_ENV=(
  --network "$NET_NAME"
  -v "$TLS_DIR/ca.crt:/tls/ca.crt:ro,z"
  -v "$DATA_VOL:/app/data"
  -e ASPNETCORE_ENVIRONMENT=Production
  -e Gateway__Hosting__AllowedHosts__0=127.0.0.1
  -e Gateway__Hosting__AllowedHosts__1=localhost
  -e Gateway__DataMasking__HmacSecretKeyVaultRef=GQ_HMAC_KEY
  -e GQ_HMAC_KEY
  -e Gateway__RestApi__BulkStream__SigningKey
  -e Gateway__Audit__ChainAnchorPath=/app/data/audit-chain.anchor
  -e Gateway__Tenancy__DefaultTenantId=gqbench
  -e Gateway__Governance__GrantRecords__SigningKey
  -e Gateway__SqlEndpoints__Directory=/app/data/queries
  -e Gateway__GovernanceDb__Provider=PostgreSql
  -e Gateway__GovernanceDb__ConnectionString
  # Benchmark-only authentication: BasicAuth admin for seeding, ForwardAuth Consumer as the measured caller.
  -e Gateway__Authentication__Mode=Both
  -e Gateway__Authentication__BasicAuth__Enabled=true
  -e Gateway__Authentication__RequireKerberosOnly=false
  -e Authentication__Realms__Realms__basic__Kind=Basic
  -e Authentication__Realms__Realms__basic__FixedTenantId=gqbench
  -e Authentication__Realms__Realms__basic__Provisioning=None
  -e Authentication__Realms__Realms__basic__AllowedGatewayRoles__0=GovernanceAdmin
  -e Gateway__Authentication__BasicAuth__Users__0__Username=gq-admin
  -e Gateway__Authentication__BasicAuth__Users__0__Password
  -e Gateway__Authentication__BasicAuth__Users__0__Sid="$ADMIN_SID"
  -e Gateway__Authentication__BasicAuth__Users__0__Roles__0=GovernanceAdmin
  -e Gateway__Authentication__ForwardAuth__Enabled=true
  -e Gateway__Authentication__ForwardAuth__TrustedNetworks__0="$SUBNET"
  -e Gateway__Authentication__ForwardAuth__SharedSecret
  -e Gateway__Authentication__ForwardAuth__GroupSource=Header
  -e Gateway__Authentication__ForwardAuth__TrustUpstreamSids=true
  -e Gateway__Authentication__ForwardAuth__AllowedRoles__0=Consumer
  -e Authentication__Realms__Realms__proxy__Kind=ForwardAuth
  -e Authentication__Realms__Realms__proxy__FixedTenantId=gqbench
  -e Authentication__Realms__Realms__proxy__Provisioning=None
  -e Authentication__Realms__Realms__proxy__AllowedGatewayRoles__0=Consumer
  # Source, endpoint and rate-limit settings of the throwaway instance.
  -e Gateway__DataSources__Connections__bench__Provider=PostgreSql
  -e Gateway__DataSources__Connections__bench__DefaultSchema=public
  -e Gateway__DataSources__Connections__bench__ConnectionString
  -e Gateway__DataSources__Connections__bench__PasswordKeyVaultRef=GQ_BENCH_PASSWORD
  -e GQ_BENCH_PASSWORD
  -e Gateway__WebSql__Enabled=true
  -e Logging__LogLevel__Autheris.Api.WebSql=Debug
  -e Gateway__WebSql__AllowedDataSources__0=bench
  -e Gateway__RateLimiting__PreAuthIpRateLimit__PermitLimit=100000
  -e Gateway__RateLimiting__PostAuthSidRateLimit__TokenBucketCapacity=100000
  -e Gateway__RateLimiting__PostAuthSidRateLimit__TokensPerSecond=10000
  -e Gateway__RateLimiting__ClientTiers__TierLimits__Standard__MaxTokensCapacity=1000000
  -e Gateway__RateLimiting__ClientTiers__TierLimits__Standard__TokenRefillRatePerSecond=100000
)

echo "Applying governance schema migrations (one-off job)..."
MIGRATE_NAME="gq-migrate-$RUN_ID"
if ! $CONTAINER_ENGINE run --name "$MIGRATE_NAME" "${RUN_ENV[@]}" autheris:measure --migrate-governance >/dev/null 2>&1; then
  echo "Error: governance migration job failed" >&2
  dump_logs "$MIGRATE_NAME"
  $CONTAINER_ENGINE rm -f "$MIGRATE_NAME" >/dev/null 2>&1 || true
  exit 1
fi
$CONTAINER_ENGINE rm -f "$MIGRATE_NAME" >/dev/null 2>&1 || true
RUN_ENV+=(-e Gateway__GovernanceDb__Migrations__Mode=Verify)

echo "Starting the gateway..."
APP_STARTED=true
$CONTAINER_ENGINE run -d --name "$APP_NAME" -p "127.0.0.1:$PORT:8080" "${RUN_ENV[@]}" autheris:measure >/dev/null
BASE="http://127.0.0.1:$PORT"
READY=false
DEADLINE=$(( $(date +%s) + 90 ))
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
  if curl -s -f -o /dev/null "$BASE/health/ready" 2>/dev/null; then
    READY=true
    break
  fi
  sleep 0.2
done
[ "$READY" = "true" ] || fail "gateway did not become ready within 90 seconds"

# ---------------------------------------------------------------- curl credentials (files mode 600, never argv)
ADMIN_RC="$WORK_DIR/admin.curlrc"
USER_RC="$WORK_DIR/user.curlrc"
( umask 077
  {
    printf 'user = "gq-admin:%s"\n' "$ADMIN_PASSWORD"
    printf 'header = "X-No-Session: 1"\n'
  } > "$ADMIN_RC"
  {
    printf 'header = "X-Forwarded-User: gq-bench"\n'
    printf 'header = "X-Forwarded-Secret: %s"\n' "$FORWARD_SECRET"
    printf 'header = "X-Forwarded-Groups: %s"\n' "$GROUP_SID"
    printf 'header = "X-Forwarded-Roles: Consumer"\n'
    printf 'header = "Content-Type: application/json"\n'
  } > "$USER_RC"
)

# ---------------------------------------------------------------- catalog push and grant
echo "Pushing the catalog ($CATALOG_TABLES tables)..."
PUT_ONE="$WORK_DIR/put-one.sh"
cat > "$PUT_ONE" <<'PUTEOF'
#!/usr/bin/env bash
set -euo pipefail
. "$GQ_LIB"
table="$1"
resp="$(curl -sS -K "$GQ_ADMIN_RC" -X PUT -H 'Content-Type: application/json' \
  -d "$(gq_catalog_definition "$table")" -w '\n%{http_code}' \
  "$GQ_BASE/api/v1/catalog/datasets/bench.public.$table/definition" 2>/dev/null || true)"
code="${resp##*$'\n'}"
if [ "$code" = "200" ] && [[ "$resp" == *'"status":"saved"'* ]]; then
  echo "saved"
else
  echo "FAIL $table http=$code"
fi
PUTEOF
chmod 0700 "$PUT_ONE"
export GQ_LIB="$SCRIPT_DIR/governed-query-lib.sh" GQ_ADMIN_RC="$ADMIN_RC" GQ_BASE="$BASE"
PUT_RESULTS="$WORK_DIR/put-results.txt"
{ seq -f 't%04g' 1 "$FILLER_TABLES"; echo gq_orders; } | xargs -P 8 -n 1 "$PUT_ONE" > "$PUT_RESULTS" || true
SAVED="$(grep -c '^saved$' "$PUT_RESULTS" || true)"
if [ "$SAVED" != "$CATALOG_TABLES" ]; then
  grep -m 5 '^FAIL' "$PUT_RESULTS" >&2 || true
  fail "catalog push saved $SAVED of $CATALOG_TABLES tables"
fi
unset GQ_LIB GQ_ADMIN_RC GQ_BASE

# The catalog push triggers change signals and search-index rebuilds; wait until the index reports every table (max 180 s) before measuring.
echo "Waiting for the catalog search index to report $CATALOG_TABLES active tables..."
SETTLE_DEADLINE=$(( $(date +%s) + 180 ))
SETTLED=false
while [ "$(date +%s)" -lt "$SETTLE_DEADLINE" ]; do
  { $CONTAINER_ENGINE logs "$APP_NAME" 2>&1 || true; } | gq_redact "$SECRETS_FILE" > "$WORK_DIR/settle-log.txt"
  if [ "$(gq_max_active_tables "$WORK_DIR/settle-log.txt")" -ge "$CATALOG_TABLES" ]; then
    SETTLED=true
    break
  fi
  sleep 3
done
if [ "$SETTLED" = "true" ]; then
  sleep 3
else
  echo "Warning: the search index did not report $CATALOG_TABLES active tables within 180 s; continuing (validation A retries 403/404)." >&2
fi

echo "Applying the consent manifest..."
VALID_UNTIL="$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)"
MANIFEST_OUT="$WORK_DIR/manifest-response.json"
CODE="$(curl -sS -o "$MANIFEST_OUT" -w '%{http_code}' -K "$ADMIN_RC" -X POST -H 'Content-Type: application/json' \
  -d "$(gq_manifest "$GROUP_SID" "$VALID_UNTIL")" "$BASE/api/v1/governance/consents/apply?mode=apply" || true)"
[ "$CODE" = "200" ] || http_fail "consent manifest apply answered HTTP $CODE" "$CODE" "$MANIFEST_OUT"
jq -e '.applied >= 1' "$MANIFEST_OUT" >/dev/null || fail "consent manifest apply did not create a consent"

# ---------------------------------------------------------------- governance proof (validation A and B)
SQL_TEXT="SELECT id, region, email, amount FROM $GQ_TABLE_ID ORDER BY id"
BODY_B="$WORK_DIR/body-measured.json"
BODY_A="$WORK_DIR/body-facts.json"
jq -cn --arg sql "$SQL_TEXT" '{sql: $sql, resultCache: {maxAgeSeconds: 0, store: false}}' > "$BODY_B"
jq -cn --arg sql "$SQL_TEXT" '{sql: $sql, resultCache: {maxAgeSeconds: 0, store: false}, datasetFacts: true}' > "$BODY_A"

post_sql() { # post_sql <bodyFile> <outFile> -> prints the HTTP status
  curl -sS -o "$2" -w '%{http_code}' -K "$USER_RC" -X POST --data-binary "@$1" "$BASE/api/v1/sql" || true
}

echo "Validation A (dataset facts)..."
A_OUT="$WORK_DIR/response-a.json"
DEADLINE=$(( $(date +%s) + 120 ))
while :; do
  CODE="$(post_sql "$BODY_A" "$A_OUT")"
  case "$CODE" in
    200) break ;;
    403|404)
      # Only these two codes mean the catalog/consent snapshot is still loading.
      [ "$(date +%s)" -lt "$DEADLINE" ] || http_fail "validation A still answered HTTP $CODE after 120 s" "$CODE" "$A_OUT"
      sleep 2 ;;
    401) http_fail "validation A answered HTTP 401: the ForwardAuth peer is not inside the trusted network or the shared secret is rejected" "$CODE" "$A_OUT" ;;
    *) http_fail "validation A answered HTTP $CODE" "$CODE" "$A_OUT" ;;
  esac
done
gq_validate_facts "$A_OUT" "$GQ_TABLE_ID" || fail "validation A failed"

echo "Validation B (measured request)..."
B_OUT="$WORK_DIR/response-b.json"
CODE="$(post_sql "$BODY_B" "$B_OUT")"
[ "$CODE" = "200" ] || http_fail "validation B answered HTTP $CODE" "$CODE" "$B_OUT"
gq_validate_response "$B_OUT" || fail "validation B failed: the measured query is not governed"
EXPECTED_SIZE="$(wc -c < "$B_OUT" | tr -d ' ')"

# ---------------------------------------------------------------- warm-up and measured loop
run_curl_batch() { # run_curl_batch <count> <outFile>: one curl process, sequential, keep-alive
  local count="$1" out="$2" cfg="$WORK_DIR/batch.curlrc"
  ( umask 077
    {
      cat "$USER_RC"
      printf 'silent\nrequest = "POST"\ndata-binary = "@%s"\n' "$BODY_B"
      printf 'write-out = "%%{http_code} %%{size_download} %%{time_total}\\n"\n'
      awk -v n="$count" -v url="$BASE/api/v1/sql" 'BEGIN { for (i = 0; i < n; i++) printf "url = \"%s\"\noutput = \"/dev/null\"\n", url }'
    } > "$cfg" )
  curl -K "$cfg" > "$out"
  rm -f "$cfg"
}

echo "Warm-up ($WARMUP requests, discarded)..."
run_curl_batch "$WARMUP" "$WORK_DIR/warmup.txt" || fail "warm-up curl run failed"
BAD_WARMUP="$(awk -v s="$EXPECTED_SIZE" '$1 != 200 || $2 != s' "$WORK_DIR/warmup.txt" | wc -l | tr -d ' ')"
if [ "$BAD_WARMUP" != "0" ]; then
  PROBE_OUT="$WORK_DIR/response-probe.json"
  PROBE_CODE="$(post_sql "$BODY_B" "$PROBE_OUT")"
  http_fail "$BAD_WARMUP warm-up requests were not HTTP 200 with the validated response size (first bad: $(awk -v s="$EXPECTED_SIZE" '$1 != 200 || $2 != s { print "http=" $1 " size=" $2; exit }' "$WORK_DIR/warmup.txt"); probe request follows)" "$PROBE_CODE" "$PROBE_OUT"
fi

echo "Measuring ($REQUESTS requests)..."
run_curl_batch "$REQUESTS" "$WORK_DIR/measured.txt" || fail "measured curl run failed"
LINES="$(wc -l < "$WORK_DIR/measured.txt" | tr -d ' ')"
[ "$LINES" = "$REQUESTS" ] || fail "expected $REQUESTS measured transfers, got $LINES"
BAD_LINES="$(awk -v s="$EXPECTED_SIZE" '$1 != 200 || $2 != s' "$WORK_DIR/measured.txt" | wc -l | tr -d ' ')"
if [ "$BAD_LINES" != "0" ]; then
  PROBE_OUT="$WORK_DIR/response-probe.json"
  PROBE_CODE="$(post_sql "$BODY_B" "$PROBE_OUT")"
  http_fail "$BAD_LINES measured requests were not HTTP 200 with the validated response size (first bad: $(awk -v s="$EXPECTED_SIZE" '$1 != 200 || $2 != s { print "http=" $1 " size=" $2; exit }' "$WORK_DIR/measured.txt"); probe request follows)" "$PROBE_CODE" "$PROBE_OUT"
fi

echo "Validation B again (after the loop)..."
AFTER_OUT="$WORK_DIR/response-after.json"
CODE="$(post_sql "$BODY_B" "$AFTER_OUT")"
[ "$CODE" = "200" ] || http_fail "validation after the loop answered HTTP $CODE" "$CODE" "$AFTER_OUT"
gq_validate_response "$AFTER_OUT" || fail "validation after the loop failed"

# ---------------------------------------------------------------- result
awk '{ printf "%.3f\n", $3 * 1000 }' "$WORK_DIR/measured.txt" > "$WORK_DIR/samples-ms.txt"
RUNNER_LABEL="${RUNNER_NAME:-local}"
gq_write_result "$OUT_FILE" "$DATE" "$SHA" "$RUNNER_LABEL" "${ImageOS:-unknown}" "${ImageVersion:-unknown}" "$SAVED" "$WARMUP" "$REQUESTS" "$WORK_DIR/samples-ms.txt" \
  || fail "writing the result failed"
chmod 644 "$OUT_FILE"
jq -r '"Governed-query latency: P50=\(.metrics.governedQueryWarmP50Milliseconds) ms | P99=\(.metrics.governedQueryWarmP99Milliseconds) ms (\(.sampling.requests) requests, \(.fixture.catalogTables) tables)"' "$OUT_FILE"
echo "Results written to: $OUT_FILE"
