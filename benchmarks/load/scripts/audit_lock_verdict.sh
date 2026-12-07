#!/usr/bin/env bash
# Decides whether the audit-chain advisory lock is a scaling bottleneck.
#
# Usage: audit_lock_verdict.sh <k1-baseline.json> <kK-baseline.json> [slow-tx.json]
# Writes the summary JSON to stdout, diagnostics to stderr.
# Exit codes: 0 = no bottleneck, 3 = bottleneck, 2 = invalid (also for missing or malformed input).
#
# Rule (baseline runs only):
#   invalid     if any run is not valid (chain, count or in-app verification failed, error rate above 1%)
#   bottleneck  if scalingEfficiency < 0.6 OR advisoryLockWaitRatio(kK) > 0.30
#   no-bottleneck otherwise
# scalingEfficiency = auditRecordsPerSecond(kK) / (K * auditRecordsPerSecond(k1)). A slow-tx run is reported only.
set -uo pipefail

RULE='bottleneck if scalingEfficiency < 0.6 or advisoryLockWaitRatio(kK) > 0.30; invalid if any run fails chain, count or in-app verification or has an error rate above 1%'

invalid() {
  echo "audit_lock_verdict: $1" >&2
  jq -n --arg rule "$RULE" --arg reason "$1" \
    '{metric:"audit-chain-load-summary", values:{scalingEfficiency:null, lockWaitRatioK:null, bottleneck:null, verdict:"invalid"}, rule:$rule, reason:$reason, runs:[]}'
  exit 2
}

command -v jq >/dev/null 2>&1 || { echo "audit_lock_verdict: jq is required" >&2; exit 2; }
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || invalid "usage: audit_lock_verdict.sh <k1.json> <kK.json> [slow.json]"

for f in "$@"; do
  [ -f "$f" ] && [ -r "$f" ] || invalid "missing or unreadable input file"
  jq -e 'type == "object"' "$f" >/dev/null 2>&1 || invalid "input file is not a JSON object"
done

# Fail-closed predicate: every verification field must be exactly the passing value; anything missing or null fails.
RUN_OK='
  (.verification.seqContiguous == true) and (.verification.chainLinked == true)
  and (.verification.inAppVerify == "succeeded") and (.verification.countMatch == true)
  and (.valid == true)
  and ((.values.requests | type) == "number") and (.values.requests > 0)
  and ((.values.errors | type) == "number") and (.values.errors <= (.values.requests * 0.01))
'
# Explicit projection: nothing outside this list reaches the summary.
PROJECT='{scenario, params:{replicas:.params.replicas, ratePerReplica:.params.ratePerReplica, offeredRate:.params.offeredRate, durationS:.params.durationS, warmupS:.params.warmupS, holdMs:.params.holdMs, holdEveryS:.params.holdEveryS},
  values:{requestsPerSecond:.values.requestsPerSecond, auditRecordsPerSecond:.values.auditRecordsPerSecond, requestLatencyP99Ms:.values.requestLatencyP99Ms, auditWriteP99Ms:.values.auditWriteP99Ms, advisoryLockWaitRatio:.values.advisoryLockWaitRatio, maxAdvisoryWaiters:.values.maxAdvisoryWaiters, errors:.values.errors, requests:.values.requests},
  verification:{seqContiguous:.verification.seqContiguous, chainLinked:.verification.chainLinked, inAppVerify:.verification.inAppVerify, countMatch:.verification.countMatch}, valid:(.valid == true)}'

for f in "$@"; do
  jq -e '(.values | type == "object") and (.verification | type == "object") and (.params | type == "object")' "$f" >/dev/null 2>&1 \
    || invalid "input file lacks params, values or verification"
  jq -e "$RUN_OK" "$f" >/dev/null 2>&1 || invalid "run is not valid: $(jq -r '.scenario // "unknown"' "$f" | tr -cd 'a-z-')"
done

K1="$1"; KK="$2"; SLOW="${3:-}"

jq -e '.params.replicas == 1' "$K1" >/dev/null 2>&1 || invalid "first file must be the single-replica run"
jq -e '(.params.replicas | type == "number") and .params.replicas >= 2' "$KK" >/dev/null 2>&1 || invalid "second file must be a multi-replica run"
for f in "$K1" "$KK"; do
  jq -e '((.values.auditRecordsPerSecond | type) == "number") and .values.auditRecordsPerSecond > 0' "$f" >/dev/null 2>&1 \
    || invalid "auditRecordsPerSecond missing or not positive"
done
jq -e '(.values.advisoryLockWaitRatio | type) == "number"' "$KK" >/dev/null 2>&1 || invalid "advisoryLockWaitRatio missing"
for f in "$K1" "$KK"; do
  jq -e '.scenario == "baseline"' "$f" >/dev/null 2>&1 || invalid "both compared runs must be baseline runs"
done
for field in ratePerReplica durationS warmupS; do
  [ "$(jq -c ".params.$field" "$K1")" = "$(jq -c ".params.$field" "$KK")" ] || invalid "runs differ in $field"
done
[ "$(jq -c '.sha' "$K1")" = "$(jq -c '.sha' "$KK")" ] || invalid "runs differ in sha"
jq -e '(.sha | type == "string") and (.sha | test("^[0-9a-f]{7}$"))' "$KK" >/dev/null 2>&1 || invalid "sha missing or malformed"

SLOW_ARGS=()
[ -n "$SLOW" ] && SLOW_ARGS=(--slurpfile slow "$SLOW")

jq -n --arg rule "$RULE" --slurpfile k1 "$K1" --slurpfile kk "$KK" "${SLOW_ARGS[@]}" "
  def project: $PROJECT;
  (\$kk[0]) as \$b | (\$k1[0]) as \$a
  | (\$b.params.replicas) as \$k
  | (\$b.values.auditRecordsPerSecond / (\$k * \$a.values.auditRecordsPerSecond)) as \$eff
  | (\$b.values.advisoryLockWaitRatio) as \$ratio
  | ((\$eff < 0.6) or (\$ratio > 0.30)) as \$bn
  | {metric:\"audit-chain-load-summary\", sha:\$b.sha,
     values:{scalingEfficiency:\$eff, lockWaitRatioK:\$ratio, bottleneck:\$bn, verdict:(if \$bn then \"bottleneck\" else \"no-bottleneck\" end)},
     rule:\$rule,
     runs:([\$a, \$b] | map(project))}
  + (if (\$ARGS.named | has(\"slow\")) then {slowTx:(\$ARGS.named.slow[0] | project | {scenario, params, requestLatencyP99Ms:.values.requestLatencyP99Ms, auditWriteP99Ms:.values.auditWriteP99Ms, maxAdvisoryWaiters:.values.maxAdvisoryWaiters, requestsPerSecond:.values.requestsPerSecond})} else {} end)
" > "${TMPDIR:-/tmp}/audit_lock_verdict.$$.json" || invalid "could not build the summary"

OUT="${TMPDIR:-/tmp}/audit_lock_verdict.$$.json"
cat "$OUT"
BN="$(jq -r '.values.bottleneck' "$OUT")"
rm -f "$OUT"
if [ "$BN" = "true" ]; then exit 3; fi
exit 0
