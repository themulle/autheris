#!/usr/bin/env bash
# Self-test for audit_lock_verdict.sh (synthetic per-run JSON fixtures, no containers).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERDICT="$SCRIPT_DIR/audit_lock_verdict.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_exit() {
  local expected="$1" label="$2"
  shift 2
  set +e
  "$@" >"$TMP_DIR/stdout" 2>"$TMP_DIR/stderr"
  local actual=$?
  set -e
  if [ "$actual" -ne "$expected" ]; then
    echo "FAIL [$label]: expected exit $expected, got $actual" >&2
    exit 1
  fi
  echo "OK [$label] (exit $actual)"
}

# make_run <file> <replicas> <recordsPerSecond> <ratio> [jq-filter]
make_run() {
  local file="$1" replicas="$2" rps="$3" ratio="$4" filter="${5:-.}"
  jq -n --argjson k "$replicas" --argjson rps "$rps" --argjson ratio "$ratio" '
    {metric:"audit-chain-load", schemaVersion:1, sha:"abc1234", date:"2026-12-07", scenario:"baseline",
     runner:{label:"local", cpus:16, memGb:32},
     params:{replicas:$k, ratePerReplica:20, offeredRate:($k*20), durationS:300, warmupS:60, holdMs:0, holdEveryS:0},
     values:{requestsPerSecond:$rps, auditRecordsPerSecond:$rps, auditRowsPerSecondAll:$rps, requestLatencyP50Ms:10,
             requestLatencyP99Ms:50, auditWriteP50Ms:2, auditWriteP99Ms:9, advisoryLockWaitSeconds:($ratio*100),
             auditWriteSeconds:100, advisoryLockWaitRatio:$ratio, maxAdvisoryWaiters:1, errors:0, requests:10000, droppedIterations:0},
     verification:{seqContiguous:true, chainLinked:true, inAppVerify:"succeeded", expectedRecords:1000, actualRecords:1000, countMatch:true},
     valid:true}' | jq "$filter" > "$file"
}

verdict_of() { jq -r '.values.verdict' "$TMP_DIR/stdout"; }

make_run "$TMP_DIR/k1.json" 1 100 0.01

# --- bottleneck decision -----------------------------------------------------
make_run "$TMP_DIR/k3-ok.json" 3 270 0.05
assert_exit 0 "no_bottleneck_when_efficient" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-ok.json"
[ "$(verdict_of)" = "no-bottleneck" ] || { echo "FAIL: expected no-bottleneck" >&2; exit 1; }

make_run "$TMP_DIR/k3-059.json" 3 177 0.05
assert_exit 3 "bottleneck_when_efficiency_0_59" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-059.json"
[ "$(verdict_of)" = "bottleneck" ] || { echo "FAIL: expected bottleneck" >&2; exit 1; }

make_run "$TMP_DIR/k3-060.json" 3 180 0.30
assert_exit 0 "no_bottleneck_at_efficiency_0_60_and_ratio_0_30" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-060.json"

make_run "$TMP_DIR/k3-r31.json" 3 270 0.31
assert_exit 3 "bottleneck_when_ratio_0_31" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-r31.json"

# --- invalid runs (fail closed, never no-bottleneck) --------------------------
check_invalid() {
  local name="$1" filter="$2"
  make_run "$TMP_DIR/$name.json" 3 270 0.05 "$filter"
  assert_exit 2 "$name" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/$name.json"
  [ "$(verdict_of)" = "invalid" ] || { echo "FAIL [$name]: verdict not invalid" >&2; exit 1; }
}
check_invalid invalid_when_chainLinked_false '.verification.chainLinked=false'
check_invalid invalid_when_seqContiguous_false '.verification.seqContiguous=false'
check_invalid invalid_when_countMatch_false '.verification.countMatch=false'
check_invalid invalid_when_inAppVerify_timeout '.verification.inAppVerify="timeout"'
check_invalid invalid_when_inAppVerify_missing 'del(.verification.inAppVerify)'
check_invalid invalid_when_field_null '.verification.chainLinked=null'
check_invalid invalid_when_error_rate_above_1pct '.values.errors=101'
check_invalid invalid_when_valid_flag_false '.valid=false'

# invalid k1 run is invalid too
make_run "$TMP_DIR/k1-bad.json" 1 100 0.01 '.verification.countMatch=false'
assert_exit 2 "invalid_when_k1_run_invalid" bash "$VERDICT" "$TMP_DIR/k1-bad.json" "$TMP_DIR/k3-ok.json"

# exactly 1% errors is still valid
make_run "$TMP_DIR/k3-err100.json" 3 270 0.05 '.values.errors=100'
assert_exit 0 "error_rate_exactly_1pct_is_valid" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-err100.json"

# --- slow-tx run: reported, never changes the verdict -------------------------
make_run "$TMP_DIR/slow.json" 3 120 0.9 '.scenario="slow-tx" | .params.holdMs=2000 | .params.holdEveryS=10 | .values.maxAdvisoryWaiters=7'
assert_exit 0 "slow_tx_never_changes_verdict" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-ok.json" "$TMP_DIR/slow.json"
[ "$(jq -r '.slowTx.maxAdvisoryWaiters' "$TMP_DIR/stdout")" = "7" ] || { echo "FAIL: slowTx not reported" >&2; exit 1; }
make_run "$TMP_DIR/slow-bad.json" 3 120 0.9 '.scenario="slow-tx" | .verification.chainLinked=false'
assert_exit 2 "invalid_when_slow_tx_run_invalid" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-ok.json" "$TMP_DIR/slow-bad.json"

# --- input errors ---------------------------------------------------------------
assert_exit 2 "exit2_on_missing_or_malformed_file (missing)" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/does-not-exist.json"
echo '{not json' > "$TMP_DIR/malformed.json"
assert_exit 2 "exit2_on_missing_or_malformed_file (malformed)" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/malformed.json"
assert_exit 2 "exit2_on_missing_argument" bash "$VERDICT" "$TMP_DIR/k1.json"
make_run "$TMP_DIR/no-values.json" 3 270 0.05 'del(.values)'
assert_exit 2 "exit2_on_missing_values" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/no-values.json"
make_run "$TMP_DIR/k-same.json" 1 100 0.01
assert_exit 2 "exit2_when_replica_counts_not_1_and_k" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k-same.json"

# --- cross-checks between the compared runs ---------------------------------------
make_run "$TMP_DIR/x-scn.json" 3 270 0.05 '.scenario="slow-tx"'
assert_exit 2 "invalid_when_kK_not_baseline" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/x-scn.json"
make_run "$TMP_DIR/x-rate.json" 3 270 0.05 '.params.ratePerReplica=21'
assert_exit 2 "invalid_when_rate_differs" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/x-rate.json"
make_run "$TMP_DIR/x-dur.json" 3 270 0.05 '.params.durationS=120'
assert_exit 2 "invalid_when_duration_differs" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/x-dur.json"
make_run "$TMP_DIR/x-warm.json" 3 270 0.05 '.params.warmupS=10'
assert_exit 2 "invalid_when_warmup_differs" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/x-warm.json"
make_run "$TMP_DIR/x-sha.json" 3 270 0.05 '.sha="def5678"'
assert_exit 2 "invalid_when_sha_differs" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/x-sha.json"
make_run "$TMP_DIR/x-k1scn.json" 1 100 0.01 '.scenario="slow-tx"'
assert_exit 2 "invalid_when_k1_not_baseline" bash "$VERDICT" "$TMP_DIR/x-k1scn.json" "$TMP_DIR/k3-ok.json"

# --- no_bottleneck_never_emitted_for_invalid_run ---------------------------------
for f in invalid_when_chainLinked_false invalid_when_inAppVerify_missing invalid_when_field_null; do
  set +e; bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/$f.json" >"$TMP_DIR/stdout" 2>/dev/null; set -e
  if grep -q 'no-bottleneck' "$TMP_DIR/stdout"; then
    echo "FAIL [no_bottleneck_never_emitted_for_invalid_run]: $f" >&2
    exit 1
  fi
done
echo "OK [no_bottleneck_never_emitted_for_invalid_run]"

# --- verdict_output_contains_no_secret_fields -------------------------------------
make_run "$TMP_DIR/k3-secret.json" 3 270 0.05 \
  '.password="CANARY-SECRET" | .values.apiKey="CANARY-SECRET" | .runner.host="CANARY-SECRET" | .params.token="CANARY-SECRET"'
assert_exit 0 "secret_fixture_runs" bash "$VERDICT" "$TMP_DIR/k1.json" "$TMP_DIR/k3-secret.json"
if grep -q 'CANARY-SECRET' "$TMP_DIR/stdout" "$TMP_DIR/stderr"; then
  echo "FAIL [verdict_output_contains_no_secret_fields]" >&2
  exit 1
fi
echo "OK [verdict_output_contains_no_secret_fields]"

echo "All audit_lock_verdict tests passed."
