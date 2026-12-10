#!/usr/bin/env bash
# ==============================================================================
# Self-test for benchmarks/scripts/check-budgets.sh
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK_SCRIPT="$SCRIPT_DIR/check-budgets.sh"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LIVE_BUDGETS_FILE="$ROOT/benchmarks/budgets.json"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# Own fixture budgets so the cases do not depend on the live benchmarks/budgets.json.
BUDGETS_FILE="$TMP_DIR/budgets.json"
cat > "$BUDGETS_FILE" <<'EOF'
{
  "schemaVersion": 1,
  "tolerancePercent": 10,
  "metrics": {
    "coreImageUncompressedMB": { "budget": 325, "unit": "MB", "source": "footprint" },
    "coldStartP50Seconds": { "budget": 3.0, "unit": "s", "source": "footprint" },
    "warmP99Milliseconds": { "budget": 3.47, "unit": "ms", "source": "footprint" },
    "ciPrCriticalPathMedianMinutes": { "budget": 30, "unit": "min", "source": "ci-duration", "tolerancePercent": 0, "comparison": "lessThan" },
    "governedQueryWarmP50Milliseconds": { "budget": 20, "unit": "ms", "source": "governed-query" },
    "governedQueryWarmP99Milliseconds": { "budget": 60, "unit": "ms", "source": "governed-query" }
  }
}
EOF

assert_exit() {
  local expected="$1"
  local label="$2"
  shift 2
  set +e
  "$@" >/dev/null 2>&1
  local actual=$?
  set -e
  if [ "$actual" -ne "$expected" ]; then
    echo "FAIL [$label]: expected exit $expected, got $actual" >&2
    exit 1
  fi
  echo "OK [$label] (exit $actual)"
}

# 1. Fixture within budget -> exit 0
cat > "$TMP_DIR/within.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrCriticalPathMedianMinutes": 25.0,
  "governedQueryWarmP50Milliseconds": 18.0,
  "governedQueryWarmP99Milliseconds": 55.0
}
EOF
SUMMARY_FILE="$TMP_DIR/summary.md"
GITHUB_STEP_SUMMARY="$SUMMARY_FILE" assert_exit 0 "fixture within budget" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/within.json"
grep -q "coreImageUncompressedMB" "$SUMMARY_FILE"

# 2. Footprint metric above budget plus tolerance (377.4 > 325 * 1.10 = 357.5) -> exit 1
cat > "$TMP_DIR/over-footprint.json" <<'EOF'
{
  "coreImageUncompressedMB": 377.4,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrCriticalPathMedianMinutes": 25.0,
  "governedQueryWarmP50Milliseconds": 18.0,
  "governedQueryWarmP99Milliseconds": 55.0
}
EOF
assert_exit 1 "footprint metric over budget plus tolerance" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/over-footprint.json"

# 3. PR CI median 30.0 min (lessThan 30) -> exit 1
cat > "$TMP_DIR/ci-30-0.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrCriticalPathMedianMinutes": 30.0,
  "governedQueryWarmP50Milliseconds": 18.0,
  "governedQueryWarmP99Milliseconds": 55.0
}
EOF
assert_exit 1 "PR CI median 30.0 min" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/ci-30-0.json"

# 4. PR CI median 29.9 min -> exit 0
cat > "$TMP_DIR/ci-29-9.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrCriticalPathMedianMinutes": 29.9,
  "governedQueryWarmP50Milliseconds": 18.0,
  "governedQueryWarmP99Milliseconds": 55.0
}
EOF
assert_exit 0 "PR CI median 29.9 min" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/ci-29-9.json"

# 5. Missing metric -> exit 1
cat > "$TMP_DIR/missing.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "governedQueryWarmP50Milliseconds": 18.0,
  "governedQueryWarmP99Milliseconds": 55.0
}
EOF
assert_exit 1 "missing metric fails closed" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/missing.json"

# 6. Null CI metric (empty sample) -> exit 1
cat > "$TMP_DIR/null-ci.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrCriticalPathMedianMinutes": null
}
EOF
assert_exit 1 "null CI metric fails closed" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/null-ci.json"

# Governed-query result files as the benchmark writes them (metrics object).
gq_result() {
  printf '{"schemaVersion":1,"source":"governed-query","metric":"governed-query","metrics":{"governedQueryWarmP50Milliseconds":%s,"governedQueryWarmP99Milliseconds":%s}}\n' "$1" "$2" > "$3"
}
printf '{"metric":"footprint","values":{"image_uncompressed_mb":340,"cold_p50_ms":3000,"warm_p99_ms":3.47}}\n' > "$TMP_DIR/footprint-only.json"
printf '{"metric":"ci-duration","values":{"ciPrCriticalPathMedianMinutes":25.0}}\n' > "$TMP_DIR/ci-only.json"

# 7. --source governed-query within budget -> exit 0
gq_result 19.5 60 "$TMP_DIR/gq-ok.json"
assert_exit 0 "governed-query within budget" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/gq-ok.json"

# 8. P99 66.1 > 60 * 1.1 -> exit 1
gq_result 19.5 66.1 "$TMP_DIR/gq-over.json"
assert_exit 1 "governed-query P99 over budget plus tolerance" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/gq-over.json"

# 9. P99 exactly 66.0 -> exit 0
gq_result 19.5 66.0 "$TMP_DIR/gq-edge.json"
assert_exit 0 "governed-query P99 exactly at the limit" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/gq-edge.json"

# 10. Only a footprint result with --source governed-query -> exit 1 (missing)
assert_exit 1 "governed-query result missing fails closed" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/footprint-only.json"

# 11. Result path does not exist -> exit 1
assert_exit 1 "result path does not exist" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/does-not-exist.json"

# 12. --source footprint --source ci-duration without governed values -> exit 0 (the release and nightly footprint gate)
assert_exit 0 "footprint and ci-duration sources ignore governed keys" bash "$CHECK_SCRIPT" --source footprint --source ci-duration "$BUDGETS_FILE" "$TMP_DIR/footprint-only.json" "$TMP_DIR/ci-only.json"

# 12b. ci-duration results that carry only the pre-#1769 keys (active run time) or the raw
#      pull request critical-path median
printf '{"metric":"ci-duration","values":{"ciPrWallClockMedianMinutes":10.0,"pr_median_minutes":10.0}}\n' > "$TMP_DIR/ci-legacy.json"
assert_exit 1 "legacy wall-clock keys do not feed the critical-path metric" bash "$CHECK_SCRIPT" --source ci-duration "$BUDGETS_FILE" "$TMP_DIR/ci-legacy.json"
printf '{"metric":"ci-duration","values":{"pr_critical_path_median_minutes":25.0}}\n' > "$TMP_DIR/ci-raw.json"
assert_exit 0 "raw critical-path median is mapped" bash "$CHECK_SCRIPT" --source ci-duration "$BUDGETS_FILE" "$TMP_DIR/ci-raw.json"

# 13. No --source, governed values missing -> exit 1
assert_exit 1 "no --source gates every key" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/footprint-only.json" "$TMP_DIR/ci-only.json"

# 14. Unknown source -> exit 1
assert_exit 1 "unknown --source" bash "$CHECK_SCRIPT" --source nope "$BUDGETS_FILE" "$TMP_DIR/gq-ok.json"

# 15. --source without value -> exit 1
assert_exit 1 "--source without value" bash "$CHECK_SCRIPT" --source
assert_exit 1 "--source followed by another option" bash "$CHECK_SCRIPT" --source --source "$BUDGETS_FILE" "$TMP_DIR/gq-ok.json"

# 16. Summary lists the governed keys and only the selected source
rm -f "$SUMMARY_FILE"
GITHUB_STEP_SUMMARY="$SUMMARY_FILE" assert_exit 0 "summary written" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/gq-ok.json"
grep -q "governedQueryWarmP99Milliseconds" "$SUMMARY_FILE"
if grep -q "coreImageUncompressedMB" "$SUMMARY_FILE"; then
  echo "FAIL [summary]: --source governed-query must not list footprint keys" >&2
  exit 1
fi

# 17. The live budgets file carries both governed keys
for key in governedQueryWarmP50Milliseconds governedQueryWarmP99Milliseconds; do
  jq -e --arg k "$key" '.metrics[$k] | .source == "governed-query" and .unit == "ms" and .budget > 0' "$LIVE_BUDGETS_FILE" >/dev/null \
    || { echo "FAIL [live budgets]: $key missing or malformed" >&2; exit 1; }
done
echo "OK [live budgets carry both governed keys]"

# malformed_json_result_fails
printf '{ not json' > "$TMP_DIR/malformed.json"
assert_exit 1 "malformed json result fails" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/malformed.json"

# non_numeric_metric_fails
gq_result '"fast"' 50 "$TMP_DIR/gq-nan.json"
assert_exit 1 "non-numeric metric fails" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/gq-nan.json"

# missing_one_of_two_governed_keys_fails
printf '{"source":"governed-query","metrics":{"governedQueryWarmP50Milliseconds":10}}\n' > "$TMP_DIR/gq-one.json"
assert_exit 1 "missing one of two governed keys fails" bash "$CHECK_SCRIPT" --source governed-query "$BUDGETS_FILE" "$TMP_DIR/gq-one.json"

# source_given_twice_gates_union
assert_exit 1 "union of sources gates governed keys too" bash "$CHECK_SCRIPT" --source footprint --source governed-query "$BUDGETS_FILE" "$TMP_DIR/footprint-only.json"
assert_exit 0 "union of sources passes when all present" bash "$CHECK_SCRIPT" --source footprint --source governed-query "$BUDGETS_FILE" "$TMP_DIR/footprint-only.json" "$TMP_DIR/gq-ok.json"

# a metric without a source cannot be silently skipped when --source is used
jq 'del(.metrics.warmP99Milliseconds.source)' "$BUDGETS_FILE" > "$TMP_DIR/budgets-nosource.json"
assert_exit 1 "metric without source fails when --source is used" bash "$CHECK_SCRIPT" --source governed-query "$TMP_DIR/budgets-nosource.json" "$TMP_DIR/gq-ok.json"

echo "All check-budgets.sh self-tests passed."
