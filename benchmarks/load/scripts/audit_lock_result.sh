#!/usr/bin/env bash
# Assembles the per-run result JSON of the audit-chain lock load test from the k6 summary and the SQL probe outputs.
# The output is built with jq over an explicit field list; raw input is never copied through.
# Exit 2 on invalid arguments or unreadable input.
set -uo pipefail

die() { echo "audit_lock_result: $1" >&2; exit 2; }
command -v jq >/dev/null 2>&1 || die "jq is required"

K6="" METRICS="" CHAIN="" VERIFY="" SCENARIO="" REPLICAS="" RATE="" DURATION="" WARMUP=""
HOLD_MS="" HOLD_EVERY="" SHA="" DATE_ISO="" LABEL="" CPUS="" MEM="" OUT=""
while [ "$#" -gt 0 ]; do
  [ "$#" -ge 2 ] || die "missing value for $1"
  case "$1" in
    --k6) K6="$2" ;;
    --metrics) METRICS="$2" ;;
    --chain) CHAIN="$2" ;;
    --verify) VERIFY="$2" ;;
    --scenario) SCENARIO="$2" ;;
    --replicas) REPLICAS="$2" ;;
    --rate) RATE="$2" ;;
    --duration) DURATION="$2" ;;
    --warmup) WARMUP="$2" ;;
    --hold-ms) HOLD_MS="$2" ;;
    --hold-every-s) HOLD_EVERY="$2" ;;
    --sha) SHA="$2" ;;
    --date) DATE_ISO="$2" ;;
    --runner-label) LABEL="$2" ;;
    --runner-cpus) CPUS="$2" ;;
    --runner-mem) MEM="$2" ;;
    --out) OUT="$2" ;;
    *) die "unknown argument $1" ;;
  esac
  shift 2
done

num() { [[ "$2" =~ ^[0-9]{1,6}$ ]] || die "$1 must be a non-negative integer"; }
[[ "$VERIFY" =~ ^(succeeded|violation|incomplete|timeout)$ ]] || die "invalid in-app verification state"
[[ "$SCENARIO" =~ ^(baseline|slow-tx)$ ]] || die "invalid scenario"
[[ "$LABEL" =~ ^(github-hosted|self-hosted|local)$ ]] || die "runner label outside the fixed set"
[[ "$SHA" =~ ^[0-9a-f]{7}$ ]] || die "sha must be 7 hex characters"
[[ "$DATE_ISO" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "date must be YYYY-MM-DD"
for pair in replicas:"$REPLICAS" rate:"$RATE" duration:"$DURATION" warmup:"$WARMUP" hold-ms:"$HOLD_MS" hold-every-s:"$HOLD_EVERY" cpus:"$CPUS" mem:"$MEM"; do
  num "${pair%%:*}" "${pair#*:}"
done
[ "$DURATION" -gt 0 ] || die "duration must be positive"
[ -n "$OUT" ] || die "missing --out"
for f in "$K6" "$METRICS" "$CHAIN"; do
  [ -f "$f" ] && [ -r "$f" ] || die "missing or unreadable input file"
  jq -e 'type == "object"' "$f" >/dev/null 2>&1 || die "input file is not a JSON object"
done

jq -n \
  --slurpfile k6 "$K6" --slurpfile m "$METRICS" --slurpfile c "$CHAIN" \
  --arg verify "$VERIFY" --arg scenario "$SCENARIO" --arg sha "$SHA" --arg date "$DATE_ISO" --arg label "$LABEL" \
  --argjson replicas "$REPLICAS" --argjson rate "$RATE" --argjson duration "$DURATION" --argjson warmup "$WARMUP" \
  --argjson holdMs "$HOLD_MS" --argjson holdEvery "$HOLD_EVERY" --argjson cpus "$CPUS" --argjson mem "$MEM" '
  def numOrNull: if type == "number" then . else null end;
  ($k6[0]) as $k | ($m[0]) as $mm | ($c[0]) as $ch
  | (($k.submitOk | numOrNull) as $s | ($k.downloadOk | numOrNull) as $d
     | if $s == null or $d == null then null else $s + $d end) as $expected
  | ($ch.allowJobRows | numOrNull) as $actual
  | (($mm.lockWaitSeconds | numOrNull) as $w | ($mm.auditWriteSeconds | numOrNull) as $a
     | if $w == null or $a == null or $a <= 0 then null else $w / $a end) as $ratio
  | (($k.submitOkMeasure | numOrNull) as $s | ($k.downloadOkMeasure | numOrNull) as $d
     | if $s == null or $d == null then null else ($s + $d) / $duration end) as $rps
  | ($ch.seqContiguous == true) as $seq | ($ch.chainLinked == true) as $link
  | ($expected != null and $actual != null and $expected == $actual) as $match
  | ($k.requests | numOrNull) as $requests | ($k.errors | numOrNull) as $errors
  | {metric:"audit-chain-load", schemaVersion:1, sha:$sha, date:$date, scenario:$scenario,
     runner:{label:$label, cpus:$cpus, memGb:$mem},
     params:{replicas:$replicas, ratePerReplica:$rate, offeredRate:($replicas * $rate), durationS:$duration, warmupS:$warmup, holdMs:$holdMs, holdEveryS:$holdEvery},
     values:{requestsPerSecond:$rps,
             auditRecordsPerSecond:($mm.allowRowsPerSecond | numOrNull),
             auditRowsPerSecondAll:($mm.allRowsPerSecond | numOrNull),
             requestLatencyP50Ms:($k.requestP50Ms | numOrNull), requestLatencyP99Ms:($k.requestP99Ms | numOrNull),
             auditWriteP50Ms:($mm.auditWriteP50Ms | numOrNull), auditWriteP99Ms:($mm.auditWriteP99Ms | numOrNull),
             advisoryLockWaitSeconds:($mm.lockWaitSeconds | numOrNull), auditWriteSeconds:($mm.auditWriteSeconds | numOrNull),
             advisoryLockWaitRatio:$ratio, maxAdvisoryWaiters:($mm.maxWaiters | numOrNull),
             errors:$errors, requests:$requests, droppedIterations:($k.droppedIterations | numOrNull)},
     verification:{seqContiguous:$seq, chainLinked:$link, inAppVerify:$verify,
                   expectedRecords:$expected, actualRecords:$actual, countMatch:$match},
     valid:($seq and $link and $verify == "succeeded" and $match
            and $requests != null and $requests > 0 and $errors != null and $errors <= ($requests * 0.01)
            and $ratio != null and $rps != null)}
' > "$OUT.tmp" || { rm -f "$OUT.tmp"; die "could not build the result"; }
mv "$OUT.tmp" "$OUT"
