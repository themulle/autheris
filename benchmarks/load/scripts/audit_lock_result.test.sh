#!/usr/bin/env bash
# Self-test for audit_lock_result.sh (synthetic k6 and SQL fixtures, no containers).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT="$SCRIPT_DIR/audit_lock_result.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL [$1]" >&2; exit 1; }

cat > "$TMP_DIR/k6.json" <<'JSON'
{"submitOk":600,"downloadOk":598,"statusReads":900,"errors":2,"requests":2100,
 "submitOkMeasure":500,"downloadOkMeasure":500,"droppedIterations":0,
 "requestP50Ms":12.5,"requestP99Ms":80.1,
 "authorization":"CANARY-SECRET","note":"CANARY-SECRET"}
JSON
cat > "$TMP_DIR/metrics.json" <<'JSON'
{"allowRowsPerSecond":3.3,"allRowsPerSecond":6.1,"auditWriteP50Ms":2.1,"auditWriteP99Ms":9.7,
 "auditWriteSeconds":40.0,"lockWaitSeconds":4.0,"maxWaiters":3,"password":"CANARY-SECRET"}
JSON
cat > "$TMP_DIR/chain.json" <<'JSON'
{"seqContiguous":true,"chainLinked":true,"allowJobRows":1198,"hostname":"CANARY-SECRET"}
JSON

run_result() {
  local out="$1"; shift
  CANARY_ENV="CANARY-SECRET" BENCH_AUDIT_HMAC_KEY="CANARY-SECRET" BENCH_DB_PASSWORD="CANARY-SECRET" \
    bash "$RESULT" --k6 "$TMP_DIR/k6.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain.json" \
    --verify succeeded --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 \
    --hold-ms 0 --hold-every-s 0 --sha abc1234 --date 2026-12-07 \
    --runner-label local --runner-cpus 16 --runner-mem 32 --out "$out" "$@"
}

run_result "$TMP_DIR/out.json"

keys() { jq -r "$1 | keys | sort | join(\",\")" "$TMP_DIR/out.json"; }
assert_keys() {
  [ "$(keys "$1")" = "$2" ] || { echo "got: $(keys "$1")" >&2; fail "result_json_has_only_allowlisted_keys $1"; }
}
assert_keys '.' 'date,metric,params,runner,scenario,schemaVersion,sha,valid,values,verification'
assert_keys '.runner' 'cpus,label,memGb'
assert_keys '.params' 'durationS,holdEveryS,holdMs,offeredRate,ratePerReplica,replicas,warmupS'
assert_keys '.values' 'advisoryLockWaitRatio,advisoryLockWaitSeconds,auditRecordsPerSecond,auditRowsPerSecondAll,auditWriteP50Ms,auditWriteP99Ms,auditWriteSeconds,droppedIterations,errors,maxAdvisoryWaiters,requestLatencyP50Ms,requestLatencyP99Ms,requests,requestsPerSecond'
assert_keys '.verification' 'actualRecords,chainLinked,countMatch,expectedRecords,inAppVerify,seqContiguous'
echo "OK [result_json_has_only_allowlisted_keys]"

if grep -q 'CANARY' "$TMP_DIR/out.json"; then fail "canary_absent_from_result"; fi
echo "OK [canary_absent_from_result]"

# computed values
[ "$(jq -r '.values.requestsPerSecond' "$TMP_DIR/out.json")" = "3.3333333333333335" ] || [ "$(jq -r '.values.requestsPerSecond|floor' "$TMP_DIR/out.json")" = "3" ] || fail "requestsPerSecond"
[ "$(jq -r '.values.advisoryLockWaitRatio' "$TMP_DIR/out.json")" = "0.1" ] || fail "advisoryLockWaitRatio"
[ "$(jq -r '.verification.expectedRecords' "$TMP_DIR/out.json")" = "1198" ] || fail "expectedRecords"
[ "$(jq -r '.verification.countMatch' "$TMP_DIR/out.json")" = "true" ] || fail "countMatch"
[ "$(jq -r '.params.offeredRate' "$TMP_DIR/out.json")" = "60" ] || fail "offeredRate"
[ "$(jq -r '.valid' "$TMP_DIR/out.json")" = "true" ] || fail "valid"
echo "OK [computed_values]"

# count mismatch -> countMatch=false, valid=false
jq '.allowJobRows=1197' "$TMP_DIR/chain.json" > "$TMP_DIR/chain-short.json"
CANARY_ENV=x bash "$RESULT" --k6 "$TMP_DIR/k6.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain-short.json" \
  --verify succeeded --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 --hold-ms 0 --hold-every-s 0 \
  --sha abc1234 --date 2026-12-07 --runner-label local --runner-cpus 16 --runner-mem 32 --out "$TMP_DIR/short.json"
[ "$(jq -r '.verification.countMatch' "$TMP_DIR/short.json")" = "false" ] || fail "countMatch_false_on_mismatch"
[ "$(jq -r '.valid' "$TMP_DIR/short.json")" = "false" ] || fail "valid_false_on_mismatch"
echo "OK [count_mismatch_is_invalid]"

# error rate above 1% -> valid=false
jq '.errors=22' "$TMP_DIR/k6.json" > "$TMP_DIR/k6-err.json"
bash "$RESULT" --k6 "$TMP_DIR/k6-err.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain.json" \
  --verify succeeded --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 --hold-ms 0 --hold-every-s 0 \
  --sha abc1234 --date 2026-12-07 --runner-label local --runner-cpus 16 --runner-mem 32 --out "$TMP_DIR/err.json"
[ "$(jq -r '.valid' "$TMP_DIR/err.json")" = "false" ] || fail "valid_false_on_error_rate"
echo "OK [error_rate_is_invalid]"

# non-succeeded in-app verification -> valid=false
for v in violation incomplete timeout; do
  bash "$RESULT" --k6 "$TMP_DIR/k6.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain.json" \
    --verify "$v" --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 --hold-ms 0 --hold-every-s 0 \
    --sha abc1234 --date 2026-12-07 --runner-label local --runner-cpus 16 --runner-mem 32 --out "$TMP_DIR/v-$v.json"
  [ "$(jq -r '.valid' "$TMP_DIR/v-$v.json")" = "false" ] || fail "valid_false_on_verify_$v"
done
echo "OK [in_app_verify_not_succeeded_is_invalid]"

expect_fail() {
  local label="$1"; shift
  set +e; "$@" >/dev/null 2>&1; local rc=$?; set -e
  [ "$rc" -eq 2 ] || fail "$label (exit $rc, expected 2)"
  echo "OK [$label]"
}
expect_fail "rejects_unknown_verify_state" bash "$RESULT" --k6 "$TMP_DIR/k6.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain.json" \
  --verify 'x;y' --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 --hold-ms 0 --hold-every-s 0 \
  --sha abc1234 --date 2026-12-07 --runner-label local --runner-cpus 16 --runner-mem 32 --out "$TMP_DIR/x.json"
expect_fail "rejects_runner_label_outside_fixed_set" bash "$RESULT" --k6 "$TMP_DIR/k6.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain.json" \
  --verify succeeded --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 --hold-ms 0 --hold-every-s 0 \
  --sha abc1234 --date 2026-12-07 --runner-label 'my-host.example' --runner-cpus 16 --runner-mem 32 --out "$TMP_DIR/x.json"
expect_fail "rejects_malformed_k6_file" bash "$RESULT" --k6 "$TMP_DIR/missing.json" --metrics "$TMP_DIR/metrics.json" --chain "$TMP_DIR/chain.json" \
  --verify succeeded --scenario baseline --replicas 3 --rate 20 --duration 300 --warmup 60 --hold-ms 0 --hold-every-s 0 \
  --sha abc1234 --date 2026-12-07 --runner-label local --runner-cpus 16 --runner-mem 32 --out "$TMP_DIR/x.json"

echo "All audit_lock_result tests passed."
