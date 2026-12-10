#!/usr/bin/env bash
# Self-test for benchmarks/scripts/ci-duration.jq (critical path and active run time), the
# needs: graph extraction of ci-duration.sh and its fail-closed behaviour.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
JQ_FILE="$SCRIPT_DIR/ci-duration.jq"
MAIN_SCRIPT="$SCRIPT_DIR/ci-duration.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# assert_minutes <label> <expected> <jobs json> [field] [dag json]
assert_minutes() {
  local label="$1" expected="$2" json="$3" field="${4:-active_minutes}" dag="${5:-[]}" actual
  actual="$(printf '%s' "$json" | jq -c --argjson dag "$dag" -f "$JQ_FILE" | jq -c ".$field")"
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

# --- Critical path over the needs: graph -------------------------------------------------
# build -> {unit, it (matrix x2)} -> report; lint runs in parallel with everything.
DAG='[
 {"id":"build","name":"Build","needs":[]},
 {"id":"unit","name":"Unit Tests","needs":["build"]},
 {"id":"it","name":"Integration (shard ${{ matrix.shard }}/2)","needs":["build"]},
 {"id":"lint","name":"lint","needs":[]},
 {"id":"report","name":"Report","needs":["unit","it"]}]'
# build 10 min; then a 30 min queue wait (excluded). unit 15 min; it shards 20 and 25 min
# (shard 2 waited 40 min behind shard 1 for a runner: contention, excluded); report 5 min;
# lint 30 min in parallel. Union of intervals: 10:00-10:30, 10:40-11:00, 11:30-12:00 -> 80 min.
# Critical path build -> it -> report = 10 + 25 + 5 = 40 min.
JOBS_DAG='{"jobs":[
 {"name":"Build","started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"name":"Unit Tests","started_at":"2026-12-06T10:40:00Z","completed_at":"2026-12-06T10:55:00Z","conclusion":"success"},
 {"name":"Integration (shard 1/2)","started_at":"2026-12-06T10:40:00Z","completed_at":"2026-12-06T11:00:00Z","conclusion":"success"},
 {"name":"Integration (shard 2/2)","started_at":"2026-12-06T11:30:00Z","completed_at":"2026-12-06T11:55:00Z","conclusion":"success"},
 {"name":"Report","started_at":"2026-12-06T11:55:00Z","completed_at":"2026-12-06T12:00:00Z","conclusion":"success"},
 {"name":"lint","started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:30:00Z","conclusion":"success"}]}'

# 7. Chain build -> it (max shard) -> report; queue, contention and the parallel lint lane excluded -> 40 min
assert_minutes "critical path excludes queue and parallel lanes" "40" "$JOBS_DAG" critical_path_minutes "$DAG"
assert_minutes "critical path nodes" '["build","it","report"]' "$JOBS_DAG" critical_path "$DAG"
assert_minutes "active union stays informational" "80" "$JOBS_DAG" active_minutes "$DAG"

# 8. A parallel root longer than the chain is the critical path -> 50 min
JOBS_LONG_LINT="$(jq -c '.jobs |= map(if .name == "lint" then .completed_at = "2026-12-06T10:50:00Z" else . end)' <<<"$JOBS_DAG")"
assert_minutes "longer parallel lane wins" "50" "$JOBS_LONG_LINT" critical_path_minutes "$DAG"

# 9. Skipped and never-started jobs weigh 0: report skipped, it never started -> build + unit = 25 min
JOBS_SKIP='{"jobs":[
 {"name":"Build","started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"name":"Unit Tests","started_at":"2026-12-06T10:10:00Z","completed_at":"2026-12-06T10:25:00Z","conclusion":"success"},
 {"name":"Integration (shard 1/2)","started_at":null,"completed_at":null,"conclusion":"cancelled"},
 {"name":"Report","started_at":"2026-12-06T10:25:00Z","completed_at":"2026-12-06T12:25:00Z","conclusion":"skipped"}]}'
assert_minutes "skipped and never-started jobs weigh 0" "25" "$JOBS_SKIP" critical_path_minutes "$DAG"

# 10. A job missing from the graph is a root (lower bound), not an error -> max(10, 35) = 35 min
JOBS_UNKNOWN='{"jobs":[
 {"name":"Build","started_at":"2026-12-06T10:00:00Z","completed_at":"2026-12-06T10:10:00Z","conclusion":"success"},
 {"name":"Renamed Job","started_at":"2026-12-06T10:10:00Z","completed_at":"2026-12-06T10:45:00Z","conclusion":"success"}]}'
assert_minutes "unknown job is a root" "35" "$JOBS_UNKNOWN" critical_path_minutes "$DAG"
assert_minutes "empty graph: every job is a root" "35" "$JOBS_UNKNOWN" critical_path_minutes '[]'
assert_minutes "no measurable job: critical path null" "null" '{"jobs":[]}' critical_path_minutes "$DAG"

# 11. needs: graph extraction from a workflow file (scalar, flow list, block list, unnamed job,
#     matrix name template, comments)
cat > "$TMP_DIR/wf.yml" <<'YML'
name: Fixture
on: [pull_request]
jobs:
  build:
    name: Build
    runs-on: ubuntu-latest
  unit:
    name: "Unit Tests"
    needs: build # scalar
    steps:
      - run: echo "needs: fake"
  it:
    name: Integration (shard ${{ matrix.shard }}/2)
    needs: [build, unit]
    strategy:
      matrix:
        shard: [1, 2]
  lint:
    runs-on: ubuntu-latest
  report:
    needs:
      - unit
      - it
    name: Report
permissions: {}
YML
EXPECTED_DAG='[{"id":"build","name":"Build","needs":[]},{"id":"unit","name":"Unit Tests","needs":["build"]},{"id":"it","name":"Integration (shard ${{ matrix.shard }}/2)","needs":["build","unit"]},{"id":"lint","name":"lint","needs":[]},{"id":"report","name":"Report","needs":["unit","it"]}]'
ACTUAL_DAG="$(bash "$MAIN_SCRIPT" --print-dag --workflow "$TMP_DIR/wf.yml" | jq -c .)"
if [ "$ACTUAL_DAG" != "$EXPECTED_DAG" ]; then
  echo "FAIL [needs graph extraction]: got $ACTUAL_DAG" >&2
  exit 1
fi
echo "OK [needs graph extraction]"
if [ "$(bash "$MAIN_SCRIPT" --print-dag | jq 'length')" -lt 1 ]; then
  echo "FAIL [needs graph of ci.yml]: no jobs" >&2
  exit 1
fi
echo "OK [needs graph of ci.yml]"
printf 'name: x\non: push\n' > "$TMP_DIR/nojobs.yml"
if bash "$MAIN_SCRIPT" --print-dag --workflow "$TMP_DIR/nojobs.yml" >/dev/null 2>&1; then
  echo "FAIL [workflow without jobs fails closed]: exit 0" >&2
  exit 1
fi
echo "OK [workflow without jobs fails closed]"

# 12. End to end with a stubbed read-only gh: one PR run and one push run. In wf.yml "it" also
#     needs "unit", so the chain is build -> unit -> it -> report = 10 + 15 + 25 + 5 = 55 min.
FAKE_BIN="$TMP_DIR/bin"
mkdir -p "$FAKE_BIN"
cat > "$FAKE_BIN/gh" <<'STUB'
#!/usr/bin/env bash
[ "${FAKE_GH_FAIL:-}" = "$1" ] && { echo "stub: simulated API failure" >&2; exit 1; }
case "$1" in
  run) printf '%s' '[{"databaseId":1,"event":"pull_request","createdAt":"2026-12-06T09:00:00Z","updatedAt":"2026-12-06T12:00:00Z"},{"databaseId":2,"event":"push","createdAt":"2026-12-06T09:30:00Z","updatedAt":"2026-12-06T12:00:00Z"}]' ;;
  api) cat "$FAKE_GH_JOBS" ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$FAKE_BIN/gh"
printf '%s' "$JOBS_DAG" > "$TMP_DIR/jobs.json"
E2E_OUT="$TMP_DIR/e2e"
PATH="$FAKE_BIN:$PATH" GH_TOKEN=stub FAKE_GH_JOBS="$TMP_DIR/jobs.json" CI_DURATION_OUT_DIR="$E2E_OUT" \
  bash "$MAIN_SCRIPT" --runs 5 --workflow "$TMP_DIR/wf.yml" >/dev/null
E2E_FILE="$(ls "$E2E_OUT"/ci-duration-*.json | head -n 1)"
E2E_VALUES="$(jq -c '[.values.ciPrCriticalPathMedianMinutes, .values.main_critical_path_median_minutes, .values.pr_active_median_minutes, .values.pr_wall_clock_median_minutes, .sample.pr_runs, .sample.main_runs]' "$E2E_FILE")"
if [ "$E2E_VALUES" != "[55,55,80,180,1,1]" ]; then
  echo "FAIL [end to end with stubbed gh]: got $E2E_VALUES" >&2
  exit 1
fi
echo "OK [end to end with stubbed gh] ($E2E_VALUES)"

# 13. Fail closed on API errors: a failing run list or jobs call exits non-zero, no result file
for failing in run api; do
  FAIL_OUT="$TMP_DIR/fail-$failing"
  if PATH="$FAKE_BIN:$PATH" GH_TOKEN=stub FAKE_GH_FAIL="$failing" FAKE_GH_JOBS="$TMP_DIR/jobs.json" CI_DURATION_OUT_DIR="$FAIL_OUT" \
    bash "$MAIN_SCRIPT" --runs 5 --workflow "$TMP_DIR/wf.yml" >/dev/null 2>&1; then
    echo "FAIL [fail closed on gh $failing error]: exit 0" >&2
    exit 1
  fi
  if ls "$FAIL_OUT"/ci-duration-*.json >/dev/null 2>&1; then
    echo "FAIL [fail closed on gh $failing error]: result file written" >&2
    exit 1
  fi
  echo "OK [fail closed on gh $failing error]"
done

# 14. ci-duration.sh without a token fails closed: no 0.0, values are null
OUT_DIR="$TMP_DIR/results"
env -u GH_TOKEN -u GITHUB_TOKEN CI_DURATION_OUT_DIR="$OUT_DIR" bash "$MAIN_SCRIPT" --runs 1 >/dev/null
RESULT_FILE="$(ls "$OUT_DIR"/ci-duration-*.json | head -n 1)"
for key in ciPrCriticalPathMedianMinutes pr_critical_path_median_minutes pr_critical_path_p90_minutes main_critical_path_median_minutes main_critical_path_p90_minutes pr_active_median_minutes; do
  if [ "$(jq -c ".values.$key" "$RESULT_FILE")" != "null" ]; then
    echo "FAIL [fail closed without token]: values.$key is not null" >&2
    exit 1
  fi
done
echo "OK [fail closed without token]"

echo "All ci-duration self-tests passed."
