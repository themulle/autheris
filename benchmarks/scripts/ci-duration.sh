#!/usr/bin/env bash
# ==============================================================================
# CI Duration Measurement Script
# Measures the CRITICAL PATH (minutes) of recent successful ci.yml pull_request and push
# runs: the longest chain of the ci.yml needs: graph, each job weighted with its compute
# time completed_at - started_at from the GitHub Actions jobs API. Runner queue time,
# waits behind independent jobs of the same run and parallel lanes off the chain are
# excluded (see ci-duration.jq). Reports the median and nearest-rank p90 per event type.
# Informational, not budgeted: the active run time (union of the job intervals) and the
# classic wall clock (updatedAt - createdAt, including queue time).
#
# The needs: graph is read from the checked-out workflow file. A job the graph does not
# know (renamed or removed since the run) counts as a root, so the value stays a lower
# bound of the true critical path.
#
# Fail closed: without a token every value is JSON null (never 0.0), which check-budgets.sh
# reports as a missing metric. With a token, any API or parse error exits non-zero instead
# of producing a value from a partial sample.
#
# Usage: ci-duration.sh [--since YYYY-MM-DD] [--runs N] [--workflow FILE] [--print-dag]
#   --since      only count runs created on or after this UTC date (default: no lower bound)
#   --runs       keep at most N most recent runs per event type (default: 20, range 1..200)
#   --workflow   workflow file the needs: graph is read from (default .github/workflows/ci.yml)
#   --print-dag  print the needs: graph as JSON and exit (no API access)
# Env: CI_DURATION_OUT_DIR overrides the output directory (default benchmarks/results).
# ==============================================================================
set -euo pipefail

SINCE=""
RUNS=20
WORKFLOW=""
PRINT_DAG=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --since)
      [ "$#" -ge 2 ] || { echo "ci-duration: --since needs a value" >&2; exit 2; }
      SINCE="$2"
      shift 2
      ;;
    --runs)
      [ "$#" -ge 2 ] || { echo "ci-duration: --runs needs a value" >&2; exit 2; }
      RUNS="$2"
      shift 2
      ;;
    --workflow)
      [ "$#" -ge 2 ] || { echo "ci-duration: --workflow needs a value" >&2; exit 2; }
      WORKFLOW="$2"
      shift 2
      ;;
    --print-dag)
      PRINT_DAG=1
      shift
      ;;
    *)
      echo "ci-duration: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done
if [ -n "$SINCE" ] && ! [[ "$SINCE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "ci-duration: --since must be YYYY-MM-DD" >&2
  exit 2
fi
if ! [[ "$RUNS" =~ ^[0-9]+$ ]] || [ "$RUNS" -lt 1 ] || [ "$RUNS" -gt 200 ]; then
  echo "ci-duration: --runs must be an integer between 1 and 200" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
WORKFLOW="${WORKFLOW:-$ROOT/.github/workflows/ci.yml}"

# Emits one TSV line per job of the workflow: id, display name (id when unnamed), needs (comma-separated).
DAG_AWK='
function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
function unq(s) { s = trim(s); if (s ~ /^".*"$/ || s ~ /^'"'"'.*'"'"'$/) s = substr(s, 2, length(s) - 2); return s }
function flush() { if (id != "") print id "\t" (name == "" ? id : name) "\t" needs; id = ""; name = ""; needs = ""; inlist = 0 }
/^jobs:[ \t]*$/ { injobs = 1; next }
injobs && /^[^ \t#]/ { flush(); injobs = 0 }
!injobs { next }
/^  [A-Za-z0-9_-]+:[ \t]*$/ { flush(); id = $0; sub(/:.*/, "", id); id = trim(id); next }
id == "" { next }
/^    [A-Za-z0-9_-]+:/ { inlist = 0 }
/^    name:/ { v = $0; sub(/^    name:/, "", v); sub(/[ \t]+#.*$/, "", v); name = unq(v); next }
/^    needs:/ {
  v = $0; sub(/^    needs:/, "", v); sub(/[ \t]+#.*$/, "", v); v = trim(v)
  if (v == "") { inlist = 1; next }
  gsub(/[\[\]]/, "", v); n = split(v, parts, ",")
  for (i = 1; i <= n; i++) { p = unq(parts[i]); if (p != "") needs = needs (needs == "" ? "" : ",") p }
  next
}
inlist && /^      - / { v = $0; sub(/^      - /, "", v); sub(/[ \t]+#.*$/, "", v); v = unq(v); if (v != "") needs = needs (needs == "" ? "" : ",") v; next }
END { flush() }
'

DAG_JSON="$(awk "$DAG_AWK" "$WORKFLOW" | jq -R -s -c '
  split("\n") | map(select(length > 0) | split("\t")
    | {id: .[0], name: .[1], needs: ((.[2] // "") | split(",") | map(select(length > 0)))})')" || {
  echo "ci-duration: cannot read the needs: graph from $WORKFLOW" >&2
  exit 1
}
if [ "$(jq 'length' <<<"$DAG_JSON")" -eq 0 ]; then
  echo "ci-duration: no jobs found in $WORKFLOW" >&2
  exit 1
fi
if [ "$PRINT_DAG" -eq 1 ]; then
  jq . <<<"$DAG_JSON"
  exit 0
fi

DATE="$(date -u +%Y-%m-%d)"
SHA="$(git rev-parse --short=7 HEAD)"
OUT_DIR="${CI_DURATION_OUT_DIR:-$ROOT/benchmarks/results}"
OUT_FILE="$OUT_DIR/ci-duration-$DATE-$SHA.json"
mkdir -p "$OUT_DIR"

calc_median() {
  local arr=("$@")
  local n="${#arr[@]}"
  if [ "$n" -eq 0 ]; then
    echo "null"
    return
  fi
  local sorted
  mapfile -t sorted < <(printf '%s\n' "${arr[@]}" | sort -n)
  local rank
  rank=$(awk -v count="$n" 'BEGIN { r = 0.5 * count; printf "%d", (r == int(r) ? r : int(r) + 1) }')
  local idx=$((rank - 1))
  if [ "$idx" -lt 0 ]; then idx=0; fi
  if [ "$idx" -ge "$n" ]; then idx=$((n - 1)); fi
  echo "${sorted[$idx]}"
}

calc_p90() {
  local arr=("$@")
  local n="${#arr[@]}"
  if [ "$n" -eq 0 ]; then
    echo "null"
    return
  fi
  local sorted
  mapfile -t sorted < <(printf '%s\n' "${arr[@]}" | sort -n)
  local rank
  rank=$(awk -v count="$n" 'BEGIN { r = 0.9 * count; printf "%d", (r == int(r) ? r : int(r) + 1) }')
  local idx=$((rank - 1))
  if [ "$idx" -lt 0 ]; then idx=0; fi
  if [ "$idx" -ge "$n" ]; then idx=$((n - 1)); fi
  echo "${sorted[$idx]}"
}

PR_CP=()
MAIN_CP=()
PR_ACTIVE=()
MAIN_ACTIVE=()
PR_WALL=()
MAIN_WALL=()
JQ_FILE="$ROOT/benchmarks/scripts/ci-duration.jq"

if command -v gh >/dev/null 2>&1 && [ -n "${GH_TOKEN:-${GITHUB_TOKEN:-}}" ]; then
  export GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  # Read-only API calls; any failure aborts (fail closed) instead of shrinking the sample.
  RUNS_JSON="$(gh run list --workflow ci.yml --status success --limit 200 --json databaseId,event,createdAt,updatedAt)" || {
    echo "ci-duration: listing ci.yml runs failed" >&2
    exit 1
  }
  ROWS="$(jq -r --arg since "$SINCE" '.[] | select(.createdAt != null and .updatedAt != null) | select($since == "" or (.createdAt[0:10] >= $since)) | [ .event, .databaseId, (((.updatedAt | fromdateiso8601) - (.createdAt | fromdateiso8601)) / 60.0 | .*100 | round / 100) ] | @tsv' <<<"$RUNS_JSON")" || {
    echo "ci-duration: unexpected run list format" >&2
    exit 1
  }
  # gh lists newest first, so the first RUNS rows per event type are the most recent ones.
  while IFS=$'\t' read -r event id wall; do
    [ -z "$event" ] && continue
    if [ "$event" = "pull_request" ]; then
      [ "${#PR_CP[@]}" -lt "$RUNS" ] || continue
    elif [ "$event" = "push" ]; then
      [ "${#MAIN_CP[@]}" -lt "$RUNS" ] || continue
    else
      continue
    fi
    [[ "$id" =~ ^[0-9]+$ ]] || { echo "ci-duration: unexpected run id" >&2; exit 1; }
    JOBS_JSON="$(gh api "repos/{owner}/{repo}/actions/runs/$id/jobs?per_page=100" --paginate | jq -s '{jobs: (map(.jobs) | add)}')" || {
      echo "ci-duration: reading the jobs of run $id failed" >&2
      exit 1
    }
    RESULT="$(jq -c --argjson dag "$DAG_JSON" -f "$JQ_FILE" <<<"$JOBS_JSON")" || {
      echo "ci-duration: evaluating the jobs of run $id failed" >&2
      exit 1
    }
    cp="$(jq -r '.critical_path_minutes' <<<"$RESULT")"
    active="$(jq -r '.active_minutes' <<<"$RESULT")"
    # A run without any measurable job carries no information; it is skipped, not counted as 0.
    [ "$cp" != "null" ] || continue
    if [ "$event" = "pull_request" ]; then
      PR_CP+=("$cp")
      PR_ACTIVE+=("$active")
      PR_WALL+=("$wall")
    else
      MAIN_CP+=("$cp")
      MAIN_ACTIVE+=("$active")
      MAIN_WALL+=("$wall")
    fi
  done <<<"$ROWS"
fi

PR_MEDIAN="$(calc_median "${PR_CP[@]}")"
MAIN_MEDIAN="$(calc_median "${MAIN_CP[@]}")"
PR_P90="$(calc_p90 "${PR_CP[@]}")"
MAIN_P90="$(calc_p90 "${MAIN_CP[@]}")"
PR_ACTIVE_MEDIAN="$(calc_median "${PR_ACTIVE[@]}")"
MAIN_ACTIVE_MEDIAN="$(calc_median "${MAIN_ACTIVE[@]}")"
PR_WALL_MEDIAN="$(calc_median "${PR_WALL[@]}")"
MAIN_WALL_MEDIAN="$(calc_median "${MAIN_WALL[@]}")"
PR_RUN_COUNT="${#PR_CP[@]}"
MAIN_RUN_COUNT="${#MAIN_CP[@]}"

HOSTNAME_VAL="$(hostname 2>/dev/null || echo "unknown")"
OS_VAL="$(uname -s 2>/dev/null || echo "unknown")"
KERNEL_VAL="$(uname -r 2>/dev/null || echo "unknown")"
ARCH_VAL="$(uname -m 2>/dev/null || echo "unknown")"
CPU_VAL="$(lscpu 2>/dev/null | grep 'Model name:' | sed 's/Model name:[[:space:]]*//' | head -n 1 || echo "unknown")"

jq -n \
  --arg metric "ci-duration" \
  --arg date "$DATE" \
  --arg sha "$SHA" \
  --arg hostname "$HOSTNAME_VAL" \
  --arg os "$OS_VAL" \
  --arg kernel "$KERNEL_VAL" \
  --arg arch "$ARCH_VAL" \
  --arg cpu "$CPU_VAL" \
  --arg method "bash benchmarks/scripts/ci-duration.sh" \
  --argjson pr_median "$PR_MEDIAN" \
  --argjson main_median "$MAIN_MEDIAN" \
  --argjson pr_p90 "$PR_P90" \
  --argjson main_p90 "$MAIN_P90" \
  --argjson pr_active "$PR_ACTIVE_MEDIAN" \
  --argjson main_active "$MAIN_ACTIVE_MEDIAN" \
  --argjson pr_wall "$PR_WALL_MEDIAN" \
  --argjson main_wall "$MAIN_WALL_MEDIAN" \
  --argjson pr_runs "$PR_RUN_COUNT" \
  --argjson main_runs "$MAIN_RUN_COUNT" \
  --arg since "$SINCE" \
  '{
    metric: $metric,
    date: $date,
    sha: $sha,
    host: {
      hostname: $hostname,
      os: $os,
      kernel: $kernel,
      arch: $arch,
      cpu: $cpu
    },
    values: {
      ciPrCriticalPathMedianMinutes: $pr_median,
      pr_critical_path_median_minutes: $pr_median,
      main_critical_path_median_minutes: $main_median,
      pr_critical_path_p90_minutes: $pr_p90,
      main_critical_path_p90_minutes: $main_p90,
      pr_active_median_minutes: $pr_active,
      main_active_median_minutes: $main_active,
      pr_wall_clock_median_minutes: $pr_wall,
      main_wall_clock_median_minutes: $main_wall
    },
    sample: {
      since: (if $since == "" then null else $since end),
      pr_runs: $pr_runs,
      main_runs: $main_runs
    },
    method: $method
  }' > "$OUT_FILE"

chmod 644 "$OUT_FILE"
echo "Results written to: $OUT_FILE"
