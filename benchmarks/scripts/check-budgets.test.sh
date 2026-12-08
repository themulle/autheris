#!/usr/bin/env bash
# ==============================================================================
# Self-test for benchmarks/scripts/check-budgets.sh
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK_SCRIPT="$SCRIPT_DIR/check-budgets.sh"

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
    "ciPrWallClockMedianMinutes": {
      "budget": 30,
      "unit": "min",
      "source": "ci-duration",
      "tolerancePercent": 0,
      "comparison": "lessThan"
    }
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
  "ciPrWallClockMedianMinutes": 25.0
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
  "ciPrWallClockMedianMinutes": 25.0
}
EOF
assert_exit 1 "footprint metric over budget plus tolerance" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/over-footprint.json"

# 3. PR CI median 30.0 min (lessThan 30) -> exit 1
cat > "$TMP_DIR/ci-30-0.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrWallClockMedianMinutes": 30.0
}
EOF
assert_exit 1 "PR CI median 30.0 min" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/ci-30-0.json"

# 4. PR CI median 29.9 min -> exit 0
cat > "$TMP_DIR/ci-29-9.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrWallClockMedianMinutes": 29.9
}
EOF
assert_exit 0 "PR CI median 29.9 min" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/ci-29-9.json"

# 5. Missing metric -> exit 1
cat > "$TMP_DIR/missing.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47
}
EOF
assert_exit 1 "missing metric fails closed" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/missing.json"

# 6. Null CI metric (empty sample) -> exit 1
cat > "$TMP_DIR/null-ci.json" <<'EOF'
{
  "coreImageUncompressedMB": 340,
  "coldStartP50Seconds": 3.0,
  "warmP99Milliseconds": 3.47,
  "ciPrWallClockMedianMinutes": null
}
EOF
assert_exit 1 "null CI metric fails closed" bash "$CHECK_SCRIPT" "$BUDGETS_FILE" "$TMP_DIR/null-ci.json"

echo "All check-budgets.sh self-tests passed."
