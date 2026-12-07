#!/usr/bin/env bash
# ==============================================================================
# Pure helper functions of the governed-query benchmark (governed-query.sh).
# No container engine, no network: everything here is testable offline with
# bash, jq and awk (governed-query.test.sh). Source this file; do not execute it.
# ==============================================================================

GQ_SOURCE_ROWS=200
GQ_VISIBLE_ROWS=100
GQ_TABLE_ID="bench.public.gq_orders"
GQ_FILTER_REGION="EU"
GQ_PLAINTEXT_EMAIL_REGEX='^customer[0-9]+@example\.com$'

# gq_percentile <p> <file>: nearest-rank percentile over the numeric lines of <file>.
# Exits 1 on an empty file, a missing file or a non-numeric line.
gq_percentile() {
  local p="$1" file="$2"
  if [ ! -s "$file" ]; then
    echo "gq_percentile: no samples in $file" >&2
    return 1
  fi
  if grep -qvE '^[0-9]+(\.[0-9]+)?$' "$file"; then
    echo "gq_percentile: non-numeric sample in $file" >&2
    return 1
  fi
  sort -n "$file" | awk -v pct="$p" '
    { v[NR] = $1 }
    END {
      r = (pct / 100.0) * NR
      rank = (r == int(r)) ? r : int(r) + 1
      if (rank < 1) rank = 1
      if (rank > NR) rank = NR
      print v[rank]
    }'
}

# gq_validate_response <body.json>: proves the measured response is governed.
# Exactly the visible rows of the row filter, only the filtered region, email masked and no plaintext canary.
gq_validate_response() {
  local body="$1"
  if [ ! -s "$body" ] || ! jq -e 'type == "object"' "$body" >/dev/null 2>&1; then
    echo "validation: response is empty or not a JSON object" >&2
    return 1
  fi
  if ! jq -e --argjson visible "$GQ_VISIBLE_ROWS" --argjson source "$GQ_SOURCE_ROWS" '
        (.rowCount == $visible) and (.rowCount < $source)
        and ((.rows | type) == "array") and ((.rows | length) == .rowCount)
        and ((.truncated // false) == false)' "$body" >/dev/null 2>&1; then
    echo "validation: row filter not applied (rowCount must be exactly the visible rows, never the source rows)" >&2
    return 1
  fi
  if ! jq -e --arg region "$GQ_FILTER_REGION" 'all(.rows[]; .region == $region)' "$body" >/dev/null 2>&1; then
    echo "validation: a row outside the filtered region was returned" >&2
    return 1
  fi
  if ! jq -e '(.columns | type) == "array" and ([.columns[] | select(.name == "email")] | length == 1) and ([.columns[] | select(.name == "email" and .masked == true)] | length == 1)' "$body" >/dev/null 2>&1; then
    echo "validation: column email is not reported as masked" >&2
    return 1
  fi
  if ! jq -e --arg re "$GQ_PLAINTEXT_EMAIL_REGEX" 'all(.rows[]; (.email | type) != "string" or ((.email | test($re)) | not))' "$body" >/dev/null 2>&1; then
    echo "validation: a plaintext email value was returned although the column is masked" >&2
    return 1
  fi
  return 0
}

# gq_validate_facts <body.json> <datasetId>: true only when the row filter is reported for the dataset.
gq_validate_facts() {
  local body="$1" dataset="$2"
  if [ ! -s "$body" ]; then
    echo "facts: empty response" >&2
    return 1
  fi
  if ! jq -e --arg d "$dataset" '[.datasetFacts.tables[]? | select(.dataset == $d and .rowFilterApplied == true)] | length == 1' "$body" >/dev/null 2>&1; then
    echo "facts: rowFilterApplied is not true for $dataset" >&2
    return 1
  fi
  return 0
}

# gq_catalog_definition <table>: body of PUT /api/v1/catalog/datasets/bench.public.<table>/definition.
gq_catalog_definition() {
  local table="$1"
  case "$table" in
    gq_orders)
      jq -cn '{schemaVersion: 1, dataSource: "bench", kind: "table",
        columns: [{name: "id", nativeType: "integer"}, {name: "region", nativeType: "text"}, {name: "email", nativeType: "text"}, {name: "amount", nativeType: "numeric(10,2)"}],
        primaryKey: ["id"]}'
      ;;
    *)
      jq -cn '{schemaVersion: 1, dataSource: "bench", kind: "table",
        columns: [{name: "id", nativeType: "integer"}, {name: "label", nativeType: "text"}, {name: "value", nativeType: "numeric(12,2)"}],
        primaryKey: ["id"]}'
      ;;
  esac
}

# gq_manifest <groupSid> <validUntil>: declarative consent manifest for the measured table.
gq_manifest() {
  local sid="$1" valid_until="$2"
  jq -cn --arg sid "$sid" --arg until "$valid_until" --arg region "$GQ_FILTER_REGION" '{
    version: "1.0",
    policies: [{
      domain: "bench", schema: "public", tableName: "gq_orders",
      granteeType: "Group", granteeRef: $sid, effect: "Allow", validUntil: $until,
      description: "governed-query benchmark: region filter and masked email",
      columnRules: [
        {columnName: "id", accessLevel: "Clear"},
        {columnName: "region", accessLevel: "Clear"},
        {columnName: "amount", accessLevel: "Clear"},
        {columnName: "email", accessLevel: "Mask"}
      ],
      rowFilters: [{columnName: "region", operator: "EQ", valueType: "string", valueJson: ("[\"" + $region + "\"]"), valueSource: "LITERAL"}]
    }]}'
}

# gq_write_result <out> <date> <sha> <runnerName> <imageOs> <imageVersion> <catalogTables> <warmup> <requests> <samplesFile>
# Every value is passed through jq --arg/--argjson; nothing is interpolated into JSON text.
# The result carries no hostname, address, secret or connection string.
gq_write_result() {
  local out="$1" date="$2" sha="$3" runner="$4" image_os="$5" image_version="$6" tables="$7" warmup="$8" requests="$9" samples="${10}"
  local p50 p99 p90 p95 min max mean
  p50="$(gq_percentile 50 "$samples")" || return 1
  p90="$(gq_percentile 90 "$samples")" || return 1
  p95="$(gq_percentile 95 "$samples")" || return 1
  p99="$(gq_percentile 99 "$samples")" || return 1
  min="$(awk 'NR == 1 || $1 < m { m = $1 } END { print m }' "$samples")"
  max="$(awk 'NR == 1 || $1 > m { m = $1 } END { print m }' "$samples")"
  mean="$(awk '{ s += $1 } END { printf "%.3f", s / NR }' "$samples")"
  local os kernel arch cpu cpus mem
  os="$(uname -s 2>/dev/null || echo unknown)"
  kernel="$(uname -r 2>/dev/null || echo unknown)"
  arch="$(uname -m 2>/dev/null || echo unknown)"
  cpu="$(lscpu 2>/dev/null | awk -F': *' '/^Model name:/ { print $2; exit }')"
  cpus="$(nproc 2>/dev/null || echo 0)"
  mem="$(awk '/^MemTotal:/ { printf "%d", $2 / 1024 }' /proc/meminfo 2>/dev/null)"
  jq -n \
    --arg date "$date" --arg sha "$sha" --arg runner "$runner" --arg imageOs "$image_os" --arg imageVersion "$image_version" \
    --arg os "$os" --arg kernel "$kernel" --arg arch "$arch" --arg cpu "${cpu:-unknown}" \
    --argjson cpuCount "${cpus:-0}" --argjson memTotalMb "${mem:-0}" \
    --argjson tables "$tables" --argjson warmup "$warmup" --argjson requests "$requests" \
    --argjson p50 "$p50" --argjson p99 "$p99" --argjson p90 "$p90" --argjson p95 "$p95" \
    --argjson min "$min" --argjson max "$max" --argjson mean "$mean" \
    --argjson sourceRows "$GQ_SOURCE_ROWS" --argjson visibleRows "$GQ_VISIBLE_ROWS" \
    --arg table "$GQ_TABLE_ID" --arg filter "region = '$GQ_FILTER_REGION'" '{
      schemaVersion: 1,
      source: "governed-query",
      metric: "governed-query",
      date: $date,
      sha: $sha,
      method: "bash benchmarks/scripts/governed-query.sh",
      host: {os: $os, kernel: $kernel, arch: $arch, cpu: $cpu, cpuCount: $cpuCount, memTotalMb: $memTotalMb},
      runner: {name: $runner, imageOs: $imageOs, imageVersion: $imageVersion},
      fixture: {catalogTables: $tables, dataSource: "bench", table: $table, sourceRows: $sourceRows, visibleRows: $visibleRows, rowFilter: $filter, maskedColumns: ["email"]},
      request: {channel: "rest-websql", method: "POST", path: "/api/v1/sql", auth: "forward-auth", resultCache: "bypass"},
      sampling: {warmup: $warmup, requests: $requests, percentileMethod: "nearest-rank", client: "curl, sequential, keep-alive"},
      metrics: {governedQueryWarmP50Milliseconds: $p50, governedQueryWarmP99Milliseconds: $p99},
      stats: {minMs: $min, p90Ms: $p90, p95Ms: $p95, maxMs: $max, meanMs: $mean},
      governance: {rowFilterApplied: true, rowsVisible: $visibleRows, rowsHidden: ($sourceRows - $visibleRows), maskedColumns: 1, validatedBefore: true, validatedAfter: true}
    }' > "$out"
}

# gq_redact <secretsFile>: stdin -> stdout with every secret line of <secretsFile> replaced by [REDACTED] (literal match, no regex).
gq_redact() {
  local secrets="$1"
  awk '
    NR == FNR { if (length($0) > 0) s[n++] = $0; next }
    {
      for (i = 0; i < n; i++) {
        while ((j = index($0, s[i])) > 0) {
          $0 = substr($0, 1, j - 1) "[REDACTED]" substr($0, j + length(s[i]))
        }
      }
      print
    }' "$secrets" -
}

# gq_describe_failure <status> <bodyFile> <secretsFile>: one diagnostic block for a non-2xx answer. A problem+json body is reduced to its
# fixed members (title, type, status, code/errorCode, traceId, detail); anything else is shown as text. Always redacted and cut to 2 KB.
gq_describe_failure() {
  local status="$1" body="$2" secrets="$3" text
  if [ -s "$body" ] && jq -e 'type == "object"' "$body" >/dev/null 2>&1; then
    text="$(jq -c '{title, type, status, code, errorCode, traceId, detail}' "$body" 2>/dev/null | sed 's/,"[a-zA-Z]*":null//g; s/"[a-zA-Z]*":null,//g')"
  elif [ -s "$body" ]; then
    text="$(head -c 2048 "$body" | tr -d '\000')"
  else
    text="(empty body)"
  fi
  printf 'HTTP %s: %s\n' "$status" "$(printf '%s' "$text" | head -c 2048)" | gq_redact "$secrets"
}

# gq_log_excerpt <logFile> <traceId>: bounded excerpt of a gateway log (JSON lines: timestamp, severity_text, body, trace_id, attributes;
# plain text lines are handled too): every line that mentions the trace id, every error/critical/fatal line, and the last 200 lines.
gq_log_excerpt() {
  local log="$1" trace="$2"
  if [ -n "$trace" ]; then
    echo "--- log lines of trace id $trace (max 100) ---"
    grep -F -- "$trace" "$log" | head -n 100 | cut -c1-4000 || true
  fi
  echo "--- error/critical/fatal log lines (max 50) ---"
  {
    while IFS= read -r line; do
      case "$line" in
        '{'*)
          printf '%s\n' "$line" | jq -rc 'select((.severity_text // .level // .severity // "" | tostring | ascii_downcase) | test("^(error|err|fatal|critical|crit|fail)$")) | tostring' 2>/dev/null || true ;;
        fail:*|crit:*) printf '%s\n' "$line" ;;
      esac
    done < <(tail -n 20000 "$log")
  } | head -n 50 | cut -c1-4000
  echo "--- last 200 log lines ---"
  tail -n 200 "$log" | cut -c1-4000
}

# gq_max_active_tables <logFile>: the highest N of "Catalog search index updated successfully. N active tables." (0 when absent).
gq_max_active_tables() {
  grep -o 'updated successfully\. [0-9]* active tables' "$1" 2>/dev/null | grep -o '[0-9]*' | sort -n | tail -n 1 | awk '{ print ($1 == "" ? 0 : $1) }' || echo 0
}
