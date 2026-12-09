#!/usr/bin/env bash
# Audit-chain lock load test: runs one scenario against 1..3 gateway replicas that share one governance database.
#
# Usage: run_audit_lock.sh --replicas K --rate R --duration D --warmup W --scenario baseline|slow-tx
#                          [--hold-ms N] [--hold-every-s N] [--out DIR] [--check-args]
#   --rate        iterations per second per replica (1..1000)
#   --duration    measurement seconds (30..3600)
#   --warmup      warm-up seconds (0..600)
#   --hold-ms     slow-tx only: how long the lock is held (1..9999, default 2000)
#   --hold-every-s slow-tx only: period of the lock holds (1..3600, default 10)
#   --out         result directory (default: benchmarks/load/results)
#   --check-args  validate the arguments and exit 0 without touching docker
# Exit codes: 0 valid run, 1 invalid run or infrastructure failure, 2 invalid arguments.
set -euo pipefail

die_args() { echo "run_audit_lock: $1" >&2; exit 2; }

REPLICAS="" RATE="" DURATION="" WARMUP="" SCENARIO="" HOLD_MS="2000" HOLD_EVERY="10" OUT_DIR="" CHECK_ONLY="no"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check-args) CHECK_ONLY="yes"; shift; continue ;;
  esac
  [ "$#" -ge 2 ] || die_args "missing value for $1"
  case "$1" in
    --replicas) REPLICAS="$2" ;;
    --rate) RATE="$2" ;;
    --duration) DURATION="$2" ;;
    --warmup) WARMUP="$2" ;;
    --scenario) SCENARIO="$2" ;;
    --hold-ms) HOLD_MS="$2" ;;
    --hold-every-s) HOLD_EVERY="$2" ;;
    --out) OUT_DIR="$2" ;;
    *) die_args "unknown argument" ;;
  esac
  shift 2
done

in_range() { # in_range <name> <value> <regex> <min> <max>
  [[ "$2" =~ $3 ]] || die_args "$1 is invalid"
  local v=$((10#$2))
  { [ "$v" -ge "$4" ] && [ "$v" -le "$5" ]; } || die_args "$1 is out of range"
}
in_range replicas "$REPLICAS" '^[1-3]$' 1 3
in_range rate "$RATE" '^[0-9]{1,4}$' 1 1000
in_range duration "$DURATION" '^[0-9]{2,4}$' 30 3600
in_range warmup "$WARMUP" '^[0-9]{1,3}$' 0 600
in_range hold-ms "$HOLD_MS" '^[0-9]{1,5}$' 1 9999
in_range hold-every-s "$HOLD_EVERY" '^[0-9]{1,4}$' 1 3600
[[ "$SCENARIO" =~ ^(baseline|slow-tx)$ ]] || die_args "scenario must be baseline or slow-tx"
if [ -n "$OUT_DIR" ]; then
  [[ "$OUT_DIR" =~ ^[A-Za-z0-9._/-]+$ ]] || die_args "out contains unsupported characters"
  [[ "$OUT_DIR" != *..* ]] || die_args "out must not contain '..'"
fi

[ "$CHECK_ONLY" = "no" ] || exit 0

# ---- from here on docker is used ------------------------------------------------------------------
BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$BENCH_DIR/results}"
COMPOSE_FILE="$BENCH_DIR/docker/docker-compose.audit-lock.yml"
SQL_DIR="$BENCH_DIR/configs/audit-lock"
mkdir -p "$OUT_DIR"

# shellcheck disable=SC1091
. "$BENCH_DIR/scripts/lib_secrets.sh"
# shellcheck disable=SC1091
. "$BENCH_DIR/scripts/audit_lock_samples.sh"
command -v jq >/dev/null 2>&1 || { echo "run_audit_lock: jq is required" >&2; exit 1; }
command -v k6 >/dev/null 2>&1 || { echo "run_audit_lock: k6 is required (scripts/install_k6.sh)" >&2; exit 1; }

COMPOSE=(docker compose -f "$COMPOSE_FILE" --profile verify)
WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { echo "[audit-lock] $*" >&2; }
psql_db() { local db="$1"; shift; "${COMPOSE[@]}" exec -T postgres psql -U postgres -d "$db" -X -At -v ON_ERROR_STOP=1 "$@"; }

wait_ready() { # wait_ready <port>
  local i
  for i in $(seq 1 150); do
    if curl -fsS -o /dev/null --max-time 3 "http://127.0.0.1:$1/health/ready" 2>/dev/null; then return 0; fi
    sleep 2
  done
  log "replica on port $1 did not become ready"
  return 1
}

SHA="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD)"
DATE_ISO="$(date -u +%Y-%m-%d)"
case "${RUNNER_ENVIRONMENT:-local}" in
  github-hosted) LABEL="github-hosted" ;;
  self-hosted) LABEL="self-hosted" ;;
  *) LABEL="local" ;;
esac
CPUS="$(nproc)"
MEM_GB="$(awk '/^MemTotal:/ {printf "%d", $2 / 1048576}' /proc/meminfo)"
if [ "$SCENARIO" = "slow-tx" ]; then RESULT_HOLD_MS="$HOLD_MS"; RESULT_HOLD_EVERY="$HOLD_EVERY"; else RESULT_HOLD_MS=0; RESULT_HOLD_EVERY=0; fi

log "fresh stack (scenario=$SCENARIO replicas=$REPLICAS)"
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --wait postgres >/dev/null
# One replica first so schema creation and seeding never race, then scale out.
"${COMPOSE[@]}" up -d --build --scale gateway=1 gateway >/dev/null
wait_ready 5100 || exit 1
if [ "$REPLICAS" -gt 1 ]; then
  "${COMPOSE[@]}" up -d --no-recreate --scale "gateway=$REPLICAS" gateway >/dev/null
  for i in $(seq 1 "$REPLICAS"); do wait_ready $((5099 + i)) || exit 1; done
fi

TARGETS=""
for i in $(seq 1 "$REPLICAS"); do TARGETS="${TARGETS:+$TARGETS,}http://127.0.0.1:$((5099 + i))"; done

PROBE_S=$((WARMUP + DURATION + 30))
psql_db postgres -v "duration_s=$PROBE_S" < "$SQL_DIR/lock_sampler.sql" >/dev/null &
PIDS+=("$!")
if [ "$SCENARIO" = "slow-tx" ]; then
  psql_db postgres -v "duration_s=$PROBE_S" -v "hold_ms=$HOLD_MS" -v "hold_every_s=$HOLD_EVERY" < "$SQL_DIR/slow_tx_holder.sql" >/dev/null &
  PIDS+=("$!")
fi
sleep 3

log "k6 run (warmup ${WARMUP}s, measure ${DURATION}s)"
K6_RC=0
k6 run --quiet -e "TARGETS=$TARGETS" -e "RATE_PER_REPLICA=$RATE" -e "WARMUP=$WARMUP" -e "DURATION=$DURATION" -e "OUT_DIR=$WORK" \
  "$BENCH_DIR/configs/k6/audit_lock.js" >"$WORK/k6.log" 2>&1 || K6_RC=$?
[ -f "$WORK/k6-summary.json" ] || { log "k6 produced no summary (exit $K6_RC)"; exit 1; }
[ "$K6_RC" -eq 0 ] || log "k6 exited with $K6_RC"

T0_MS="$(grep -o 'AUDIT_LOCK_T0 [0-9]*' "$WORK/k6.log" | head -1 | cut -d' ' -f2)"
[[ "$T0_MS" =~ ^[0-9]+$ ]] || { log "k6 start marker missing"; exit 1; }
WIN_T0="$(awk -v t="$T0_MS" -v w="$WARMUP" 'BEGIN {printf "%.3f", t / 1000 + w}')"
WIN_T1="$(awk -v a="$WIN_T0" -v d="$DURATION" 'BEGIN {printf "%.3f", a + d}')"

log "waiting for the probes"
for pid in "${PIDS[@]}"; do
  PROBE_RC=0
  wait "$pid" 2>/dev/null || PROBE_RC=$?
  [ "$PROBE_RC" -eq 0 ] || { log "a database probe failed (exit $PROBE_RC)"; exit 1; }
done
PIDS=()

AGG="$(psql_db postgres -v "t0=$WIN_T0" -v "t1=$WIN_T1" < "$SQL_DIR/lock_sample_aggregate.sql")"
[[ "$AGG" =~ ^([0-9]+(\.[0-9]+)?)\ ([0-9]+)\ ([0-9]+)$ ]] || { log "lock sample aggregate unreadable"; exit 1; }
LOCK_WAIT_S="${BASH_REMATCH[1]}"
MAX_WAITERS="${BASH_REMATCH[3]}"
SAMPLE_COUNT="${BASH_REMATCH[4]}"
samples_sufficient "$SAMPLE_COUNT" "$DURATION" || { log "too few lock samples in the window ($SAMPLE_COUNT)"; exit 1; }

psql_db governance -v "t0=$WIN_T0" -v "t1=$WIN_T1" -v "lock_wait_seconds=$LOCK_WAIT_S" -v "max_waiters=$MAX_WAITERS" \
  < "$SQL_DIR/audit_metrics.sql" > "$WORK/metrics.json"
psql_db governance < "$SQL_DIR/chain_check.sql" > "$WORK/chain.json"

log "in-app chain verification"
"${COMPOSE[@]}" stop gateway >/dev/null 2>&1 || true
"${COMPOSE[@]}" up -d --no-deps verifier >/dev/null
VERIFY="timeout"
for _ in $(seq 1 150); do
  VLOG="$("${COMPOSE[@]}" logs --no-color verifier 2>/dev/null || true)"
  if grep -q 'Audit hash chain verification succeeded' <<<"$VLOG"; then VERIFY="succeeded"; break; fi
  if grep -q 'AUDIT HASH CHAIN VIOLATION' <<<"$VLOG"; then VERIFY="violation"; break; fi
  if grep -q 'Audit hash chain verification could not be completed' <<<"$VLOG"; then VERIFY="incomplete"; break; fi
  sleep 2
done

RESULT_FILE="$OUT_DIR/audit-chain-load-$DATE_ISO-$SHA-k$REPLICAS-$SCENARIO.json"
bash "$BENCH_DIR/scripts/audit_lock_result.sh" \
  --k6 "$WORK/k6-summary.json" --metrics "$WORK/metrics.json" --chain "$WORK/chain.json" --verify "$VERIFY" \
  --scenario "$SCENARIO" --replicas "$REPLICAS" --rate "$RATE" --duration "$DURATION" --warmup "$WARMUP" \
  --hold-ms "$RESULT_HOLD_MS" --hold-every-s "$RESULT_HOLD_EVERY" --sha "$SHA" --date "$DATE_ISO" \
  --runner-label "$LABEL" --runner-cpus "$CPUS" --runner-mem "$MEM_GB" --out "$RESULT_FILE"

log "result written to $RESULT_FILE"
if [ "$(jq -r '.valid' "$RESULT_FILE")" != "true" ]; then
  log "run is invalid"
  exit 1
fi
