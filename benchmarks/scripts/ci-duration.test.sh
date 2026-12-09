#!/usr/bin/env bash
# Self-test for benchmarks/scripts/ci-duration.jq and the fail-closed behaviour of ci-duration.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JQ_FILE="$SCRIPT_DIR/ci-duration.jq"
MAIN_SCRIPT="$SCRIPT_DIR/ci-duration.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_minutes() {
  local label="$1" expected="$2" json="$3" actual
  actual="$(printf '%s' "$json" | jq -c -f "$JQ_FILE")"
  if [ "$actual" != "$expected" ]; then
    echo "FAIL [$label]: expected $expected, got $actual" >&2
    exit 1
  fi
  echo "OK [$label] ($actual)"
}

# 1. Two overlapping jobs: 00:00-00:10 and 00:05-00:20 -> 20 min
assert_minutes "overlapping jobs" "20" '{"jobs":[
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"started_at":"2026-12-06T10:05:00Z","completed_at":"2026-12-06T10:20:00Z","conclusion":"success"}]}'

# 2. Two stages separated by a 60 minute gap: 10 + 10 -> 20 min
assert_minutes "gap between stages excluded" "20" '{"jobs":[
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"started_at":"2026-12-06T11:10:00Z","completed_at":"2026-12-06T11:20:00Z","conclusion":"success"}]}'

# 3. Skipped job with timestamps is ignored -> 10 min
assert_minutes "skipped job ignored" "10" '{"jobs":[
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T12:00:00Z","conclusion":"skipped"}]}'

# 4. Null started_at is ignored -> 10 min
assert_minutes "null started_at ignored" "10" '{"jobs":[
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"started_at":null,"completed_at":"2026-12-06T12:00:00Z","conclusion":"success"}]}'

# 5. No measurable job -> null
assert_minutes "no measurable job" "null" '{"jobs":[
 {"started_at":null,"completed_at":null,"conclusion":null},
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"skipped"}]}'
assert_minutes "empty jobs" "null" '{"jobs":[]}'

# 6. Job contained within another is counted once -> 30 min
assert_minutes "contained job counted once" "30" '{"jobs":[
 {"started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:30:00Z","conclusion":"success"},
 {"started_at":"2026-12-06T10:10:00Z","completed_at":"2026-12-06T10:20:00Z","conclusion":"success"}]}'

# 7. ci-duration.sh without a token fails closed: no 0.0, values are null
OUT_DIR="$TMP_DIR/results"
env -u GH_TOKEN -u GITHUB_TOKEN CI_DURATION_OUT_DIR="$OUT_DIR" bash "$MAIN_SCRIPT" --runs 1 >/dev/null
RESULT_FILE="$(ls "$OUT_DIR"/ci-duration-*.json | head -n 1)"
for key in ciPrWallClockMedianMinutes pr_median_minutes pr_p90_minutes main_median_minutes main_p90_minutes; do
  if [ "$(jq -c ".values.$key" "$RESULT_FILE")" != "null" ]; then
    echo "FAIL [fail closed without token]: values.$key is not null" >&2
    exit 1
  fi
done
echo "OK [fail closed without token]"

echo "All ci-duration self-tests passed."
