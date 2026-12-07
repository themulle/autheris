#!/usr/bin/env bash
# ==============================================================================
# Offline self-test for governed-query-lib.sh and the guard rails of governed-query.sh.
# Needs bash, jq and awk only: no container engine, no network.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MAIN_SCRIPT="$SCRIPT_DIR/governed-query.sh"
CHECK_SCRIPT="$SCRIPT_DIR/check-budgets.sh"
# shellcheck source=benchmarks/scripts/governed-query-lib.sh
. "$SCRIPT_DIR/governed-query-lib.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ok() { echo "OK [$1]"; }
fail() { echo "FAIL [$1]" >&2; exit 1; }

expect_status() { # expect_status <expected> <label> <command...>
  local expected="$1" label="$2" actual
  shift 2
  set +e
  "$@" >/dev/null 2>&1
  actual=$?
  set -e
  [ "$actual" -eq "$expected" ] || { echo "FAIL [$label]: expected exit $expected, got $actual" >&2; exit 1; }
  ok "$label"
}

# A governed response: 100 EU rows, email masked, no plaintext.
GOOD="$TMP_DIR/good.json"
jq -n '{
  columns: [{name:"id",type:"integer",nullable:false,masked:false},{name:"region",type:"varchar",nullable:true,masked:false},
            {name:"email",type:"varchar",nullable:true,masked:true},{name:"amount",type:"decimal(10,2)",nullable:true,masked:false}],
  rows: [range(1;101) | {id: (2*. - 1), region: "EU", email: "c9f2ab7e", amount: (. * 3)}],
  rowCount: 100, truncated: false}' > "$GOOD"
expect_status 0 "validator accepts a governed response" gq_validate_response "$GOOD"

mutate() { jq "$1" "$GOOD" > "$TMP_DIR/$2.json"; }

# validator_rejects_unfiltered_rows
jq -n '{columns: [{name:"email",masked:true}], rows: [range(0;200) | {id: ., region: "EU", email: "x"}], rowCount: 200, truncated: false}' > "$TMP_DIR/unfiltered.json"
expect_status 1 "validator_rejects_unfiltered_rows" gq_validate_response "$TMP_DIR/unfiltered.json"

# validator_rejects_wrong_region_row
mutate '.rows[7].region = "US"' wrong-region
expect_status 1 "validator_rejects_wrong_region_row" gq_validate_response "$TMP_DIR/wrong-region.json"

# validator_rejects_plaintext_email_when_masked_flag_true
mutate '.rows[3].email = "customer7@example.com"' plaintext
expect_status 1 "validator_rejects_plaintext_email_when_masked_flag_true" gq_validate_response "$TMP_DIR/plaintext.json"

mutate '.columns |= map(if .name == "email" then .masked = false else . end)' unmasked-flag
expect_status 1 "validator rejects masked:false" gq_validate_response "$TMP_DIR/unmasked-flag.json"

# validator_rejects_missing_columns_or_empty_body
mutate 'del(.columns)' no-columns
expect_status 1 "validator_rejects_missing_columns_or_empty_body (no columns)" gq_validate_response "$TMP_DIR/no-columns.json"
: > "$TMP_DIR/empty.json"
expect_status 1 "validator_rejects_missing_columns_or_empty_body (empty body)" gq_validate_response "$TMP_DIR/empty.json"
printf '[]' > "$TMP_DIR/array.json"
expect_status 1 "validator rejects a non-object body" gq_validate_response "$TMP_DIR/array.json"
mutate '.truncated = true' truncated
expect_status 1 "validator rejects a truncated result" gq_validate_response "$TMP_DIR/truncated.json"
expect_status 1 "validator rejects a missing file" gq_validate_response "$TMP_DIR/nope.json"

# facts
printf '{"datasetFacts":{"truncated":false,"tables":[{"dataset":"bench.public.gq_orders","tags":[],"rowFilterApplied":true,"rowFilters":[]}]}}' > "$TMP_DIR/facts-true.json"
printf '{"datasetFacts":{"truncated":false,"tables":[{"dataset":"bench.public.gq_orders","tags":[],"rowFilterApplied":false,"rowFilters":[]}]}}' > "$TMP_DIR/facts-false.json"
printf '{"rowCount":1}' > "$TMP_DIR/facts-missing.json"
printf '{"datasetFacts":{"tables":[{"dataset":"bench.public.other","rowFilterApplied":true}]}}' > "$TMP_DIR/facts-other.json"
expect_status 0 "facts true passes" gq_validate_facts "$TMP_DIR/facts-true.json" bench.public.gq_orders
expect_status 1 "facts_false_or_missing_fails (false)" gq_validate_facts "$TMP_DIR/facts-false.json" bench.public.gq_orders
expect_status 1 "facts_false_or_missing_fails (missing)" gq_validate_facts "$TMP_DIR/facts-missing.json" bench.public.gq_orders
expect_status 1 "facts for another dataset fail" gq_validate_facts "$TMP_DIR/facts-other.json" bench.public.gq_orders

# percentile
seq 1 100 > "$TMP_DIR/p100.txt"
[ "$(gq_percentile 50 "$TMP_DIR/p100.txt")" = "50" ] || fail "p50 of 1..100"
[ "$(gq_percentile 99 "$TMP_DIR/p100.txt")" = "99" ] || fail "p99 of 1..100"
ok "percentile of 1..100"
echo 7.5 > "$TMP_DIR/one.txt"
[ "$(gq_percentile 99 "$TMP_DIR/one.txt")" = "7.5" ] || fail "percentile of one value"
ok "percentile of one value"
printf '3\n1\n2\n' > "$TMP_DIR/unsorted.txt"
[ "$(gq_percentile 50 "$TMP_DIR/unsorted.txt")" = "2" ] || fail "percentile sorts numerically"
ok "percentile sorts numerically"
: > "$TMP_DIR/none.txt"
expect_status 1 "percentile of empty input fails" gq_percentile 50 "$TMP_DIR/none.txt"
printf '1\nabc\n' > "$TMP_DIR/bad.txt"
expect_status 1 "percentile with a non-numeric line fails" gq_percentile 50 "$TMP_DIR/bad.txt"

# catalog and manifest
gq_catalog_definition t0001 | jq -e '.dataSource == "bench" and .kind == "table" and .primaryKey == ["id"] and (.columns | length) == 3' >/dev/null || fail "filler catalog definition"
gq_catalog_definition gq_orders | jq -e '.dataSource == "bench" and .primaryKey == ["id"] and (.columns | map(.name) == ["id","region","email","amount"])' >/dev/null || fail "target catalog definition"
ok "catalog definitions"
gq_manifest S-1-5-21-1-2-3-4 2030-01-01T00:00:00Z | jq -e '
  .policies[0] | .granteeType == "Group" and .granteeRef == "S-1-5-21-1-2-3-4" and .effect == "Allow" and .validUntil == "2030-01-01T00:00:00Z"
  and (.columnRules | map(select(.columnName == "email" and .accessLevel == "Mask")) | length) == 1
  and (.rowFilters[0] | .columnName == "region" and .operator == "EQ" and .valueSource == "LITERAL" and .valueJson == "[\"EU\"]")' >/dev/null || fail "manifest"
ok "manifest"

# result writing
SECRET_A="s3cr3t-value-A-0123456789abcdef"
SECRET_B="PW-B/with+special=chars"
awk 'BEGIN { for (i = 1; i <= 1000; i++) printf "%.3f\n", 5 + (i % 50) / 10 }' > "$TMP_DIR/samples.txt"
gq_write_result "$TMP_DIR/result.json" 2026-12-07 abc1234 "runner-1" "ubuntu24" "20260101.1" 5000 200 1000 "$TMP_DIR/samples.txt"
jq -e '.source == "governed-query" and .fixture.catalogTables == 5000 and .sampling.requests == 1000
  and (.metrics.governedQueryWarmP50Milliseconds | type) == "number" and (.metrics.governedQueryWarmP99Milliseconds | type) == "number"' "$TMP_DIR/result.json" >/dev/null || fail "result shape"
ok "result shape"

# The written result passes the gate against fixture budgets
cat > "$TMP_DIR/budgets.json" <<'JSON'
{"schemaVersion":1,"tolerancePercent":10,"metrics":{
 "governedQueryWarmP50Milliseconds":{"budget":20,"unit":"ms","source":"governed-query"},
 "governedQueryWarmP99Milliseconds":{"budget":60,"unit":"ms","source":"governed-query"},
 "coreImageUncompressedMB":{"budget":325,"unit":"MB","source":"footprint"}}}
JSON
expect_status 0 "written result passes check-budgets --source governed-query" bash "$CHECK_SCRIPT" --source governed-query "$TMP_DIR/budgets.json" "$TMP_DIR/result.json"

# result_json_has_no_secret_values_or_hostname
HOST_NAME="$(hostname 2>/dev/null || true)"
for needle in "$SECRET_A" "$SECRET_B"; do
  grep -qF -- "$needle" "$TMP_DIR/result.json" && fail "result contains a secret value"
done
jq -e 'has("hostname") | not' "$TMP_DIR/result.json" >/dev/null && jq -e '.host | has("hostname") | not' "$TMP_DIR/result.json" >/dev/null || fail "result carries a hostname field"
if [ -n "$HOST_NAME" ] && [ "${#HOST_NAME}" -ge 4 ] && grep -qF -- "$HOST_NAME" "$TMP_DIR/result.json"; then
  fail "result contains the hostname"
fi
# The kernel release (for example 6.18.33.2-...) is the only legitimate dotted-number field.
if jq 'del(.host.kernel)' "$TMP_DIR/result.json" | grep -qiE 'password|connectionstring|[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}'; then
  fail "result contains password, connection string or address text"
fi
ok "result_json_has_no_secret_values_or_hostname"

# result_json_built_with_jq_arg_quoting_hostile_input
HOSTILE='x", "injected": true, "q": "\'"'"'$(touch /tmp/pwned)`id`\\'
gq_write_result "$TMP_DIR/hostile.json" 2026-12-07 "$HOSTILE" "$HOSTILE" "$HOSTILE" "$HOSTILE" 5000 200 1000 "$TMP_DIR/samples.txt"
jq -e --arg h "$HOSTILE" 'has("injected") | not' "$TMP_DIR/hostile.json" >/dev/null || fail "hostile input injected a key"
jq -e --arg h "$HOSTILE" '.sha == $h and .runner.name == $h' "$TMP_DIR/hostile.json" >/dev/null || fail "hostile input not preserved verbatim as a string"
[ ! -e /tmp/pwned ] || fail "hostile input executed"
ok "result_json_built_with_jq_arg_quoting_hostile_input"
# an invalid number never produces a result silently
expect_status 1 "result writer refuses empty samples" gq_write_result "$TMP_DIR/none.json" d s r o v 5000 200 1000 "$TMP_DIR/none.txt"

# redaction
printf '%s\n%s\n' "$SECRET_A" "$SECRET_B" > "$TMP_DIR/secrets.txt"
REDACTED="$(printf 'a %s b\nPW %s;%s\nclean\n' "$SECRET_A" "$SECRET_B" "$SECRET_A" | gq_redact "$TMP_DIR/secrets.txt")"
case "$REDACTED" in *"$SECRET_A"*|*"$SECRET_B"*) fail "redactor leaked a secret" ;; esac
[[ "$REDACTED" == *clean* && "$REDACTED" == *"[REDACTED]"* ]] || fail "redactor output unexpected"
ok "redactor replaces literal secrets"

# diagnostics: a failed answer prints status and fixed problem members, redacted and bounded
printf '{"title":"Internal Server Error","type":"about:blank","status":500,"code":"INTERNAL_ERROR","traceId":"t-1","detail":"boom %s","extra":"hidden","errorCode":null}' "$SECRET_A" > "$TMP_DIR/problem.json"
DESC="$(gq_describe_failure 500 "$TMP_DIR/problem.json" "$TMP_DIR/secrets.txt")"
[[ "$DESC" == "HTTP 500: "* && "$DESC" == *INTERNAL_ERROR* && "$DESC" == *t-1* ]] || fail "failure description misses status, code or trace id"
case "$DESC" in *"$SECRET_A"*|*hidden*|*errorCode*) fail "failure description leaked a secret, an extra member or a null member" ;; esac
head -c 5000 /dev/zero | tr '\0' 'x' > "$TMP_DIR/big.txt"
[ "$(gq_describe_failure 502 "$TMP_DIR/big.txt" "$TMP_DIR/secrets.txt" | wc -c)" -le 2100 ] || fail "failure description is not bounded"
: > "$TMP_DIR/empty-body.txt"
[[ "$(gq_describe_failure 500 "$TMP_DIR/empty-body.txt" "$TMP_DIR/secrets.txt")" == *"(empty body)"* ]] || fail "empty body not described"
# Only the WebSQL failure category may log at Debug (SafeLog writes the full exception there); a broad Debug level floods the log.
[ "$(grep -c -- 'Logging__LogLevel' "$MAIN_SCRIPT")" -eq 1 ] || fail "exactly one Logging__LogLevel override expected"
grep -qF -- '-e Logging__LogLevel__Autheris.Api.WebSql=Debug' "$MAIN_SCRIPT" || fail "WebSQL failure category must log the full exception at Debug"
grep -qF -- 'dump_logs_for_trace' "$MAIN_SCRIPT" || fail "trace id log excerpt missing"
grep -qF -- 'active tables' "$MAIN_SCRIPT" || fail "catalog settle wait missing"
# log excerpt: JSON severity filtering, trace id lines, bounded output
{
  printf '{"timestamp":"t","severity_text":"INFO","body":"hello","trace_id":"aaa"}\n'
  printf '{"timestamp":"t","severity_text":"ERROR","body":"WebSQL Execution Failed","trace_id":"tr-123","attributes":{"x":1}}\n'
  printf '{"timestamp":"t","severity_text":"Warning","body":"warn","trace_id":"bbb"}\n'
  printf '{"timestamp":"t","severity_text":"Critical","body":"crit line"}\n'
  printf 'fail: Autheris.Foo[0] plain text error line\n'
  printf '{"timestamp":"t","severity_text":"INFO","body":"Catalog search index updated successfully. 4200 active tables."}\n'
  printf '{"timestamp":"t","severity_text":"INFO","body":"Catalog search index updated successfully. 5000 active tables."}\n'
  printf '{"timestamp":"t","severity_text":"INFO","body":"Catalog search index updated successfully. 123 active tables."}\n'
} > "$TMP_DIR/app.log"
EXCERPT="$(gq_log_excerpt "$TMP_DIR/app.log" tr-123)"
[[ "$EXCERPT" == *"WebSQL Execution Failed"* && "$EXCERPT" == *"crit line"* && "$EXCERPT" == *"plain text error line"* ]] || fail "log excerpt misses error lines"
[ "$(gq_max_active_tables "$TMP_DIR/app.log")" = "5000" ] || fail "active table count not extracted"
printf 'nothing here\n' > "$TMP_DIR/app-none.log"
[ "$(gq_max_active_tables "$TMP_DIR/app-none.log")" = "0" ] || fail "missing count must be 0"
seq 1 5000 | sed 's/^/{"severity_text":"INFO","body":"line /;s/$/"}/' > "$TMP_DIR/app-big.log"
[ "$(gq_log_excerpt "$TMP_DIR/app-big.log" "" | wc -l)" -le 260 ] || fail "log excerpt is not bounded"
grep -qF 'http_fail "validation A answered HTTP $CODE"' "$MAIN_SCRIPT" || fail "validation A does not print the failure body"
ok "failure diagnostics are redacted and bounded"

# requests_below_1000_refused_without_engine_call (engine would exit 1 anyway, so also prove the message and ordering)
set +e
OUT="$(CONTAINER_ENGINE=/bin/false bash "$MAIN_SCRIPT" --allow-dirty --requests 999 2>&1)"
STATUS=$?
set -e
[ "$STATUS" -eq 1 ] || fail "requests below 1000 must exit 1 (got $STATUS)"
[[ "$OUT" == *"at least 1000"* ]] || fail "refusal message missing"
[[ "$OUT" != *"Building benchmark"* && "$OUT" != *"Engine:"* ]] || fail "script proceeded past argument validation"
ok "requests_below_1000_refused_without_engine_call"
expect_status 1 "non-numeric --requests refused" env CONTAINER_ENGINE=/bin/false bash "$MAIN_SCRIPT" --allow-dirty --requests abc
expect_status 1 "unknown argument refused" env CONTAINER_ENGINE=/bin/false bash "$MAIN_SCRIPT" --bogus

# static properties of governed-query.sh
if grep -nE '(^|[[:space:];])set[[:space:]]+-[a-zA-Z]*x|xtrace' "$MAIN_SCRIPT" "$SCRIPT_DIR/governed-query-lib.sh" >/dev/null; then fail "script enables xtrace"; fi
ok "script_never_enables_xtrace"

grep -qF -- '127.0.0.1:$PORT:8080' "$MAIN_SCRIPT" || fail "published port must be bound to 127.0.0.1"
grep -qF -- '192.168.250.0/24' "$MAIN_SCRIPT" || fail "trusted subnet missing"
if grep -nE '0\.0\.0\.0|/0([^0-9a-zA-Z]|$)' "$MAIN_SCRIPT" >/dev/null; then fail "a /0 or 0.0.0.0 network appears in the script"; fi
if grep -nE -- '(-p|--publish)[[:space:]]+"?\$?\{?[A-Za-z_]*\}?:?[0-9]*:8080' "$MAIN_SCRIPT" | grep -vF '127.0.0.1:' >/dev/null; then fail "a port is published without loopback binding"; fi
if grep -nE -- '-e [A-Za-z_]*(SECRET|PASSWORD|KEY|ConnectionString)[A-Za-z_]*=' "$MAIN_SCRIPT" >/dev/null; then fail "a secret is passed as -e NAME=value"; fi
ok "script_uses_loopback_port_binding_and_subnet_only_trust"

# Benchmark-only auth wiring: BasicAuth must be enabled with a Basic realm, Kerberos-only off, the quota relaxed for the Standard tier.
for setting in \
  Gateway__Authentication__BasicAuth__Enabled=true \
  Gateway__Authentication__RequireKerberosOnly=false \
  Authentication__Realms__Realms__basic__Kind=Basic \
  Authentication__Realms__Realms__basic__FixedTenantId=gqbench \
  Authentication__Realms__Realms__basic__Provisioning=None \
  Authentication__Realms__Realms__basic__AllowedGatewayRoles__0=GovernanceAdmin \
  Gateway__RateLimiting__ClientTiers__TierLimits__Standard__MaxTokensCapacity=1000000 \
  Gateway__RateLimiting__ClientTiers__TierLimits__Standard__TokenRefillRatePerSecond=100000; do
  grep -qF -- "-e $setting" "$MAIN_SCRIPT" || fail "gateway setting missing: $setting"
done
ok "script_enables_basic_auth_realm_and_relaxes_standard_tier_quota"

# Outside Development a data source connection string never carries a password: it comes from a vault ref resolved from the environment.
if grep -nE 'DataSources__Connections__[A-Za-z0-9_]+__ConnectionString=.*Password=' "$MAIN_SCRIPT" >/dev/null; then fail "a data source connection string carries a password"; fi
if grep -nE '^export Gateway__DataSources__Connections__bench__ConnectionString=.*Password' "$MAIN_SCRIPT" >/dev/null; then fail "the bench connection string carries a password"; fi
grep -qF -- '-e Gateway__DataSources__Connections__bench__PasswordKeyVaultRef=GQ_BENCH_PASSWORD' "$MAIN_SCRIPT" || fail "bench PasswordKeyVaultRef missing"
grep -qE '^  -e GQ_BENCH_PASSWORD$' "$MAIN_SCRIPT" || fail "bench password is not passed as -e NAME"
grep -qE '^export GQ_BENCH_PASSWORD=' "$MAIN_SCRIPT" || fail "bench password is not exported"
ok "script_supplies_datasource_password_via_vault_ref"

grep -qF -- '::add-mask::' "$MAIN_SCRIPT" || fail "secrets are not masked in GitHub Actions"
grep -qF -- 'GITHUB_ACTIONS' "$MAIN_SCRIPT" || fail "masking is not conditional on GITHUB_ACTIONS"
for name in PG_PASSWORD BENCH_PASSWORD ADMIN_PASSWORD FORWARD_SECRET HMAC_KEY BULK_KEY GRANT_KEY; do
  grep -E '^for secret in ' "$MAIN_SCRIPT" | grep -qF "\"\$$name\"" || fail "secret $name is not registered for masking"
done
grep -qF -- 'gq_redact' "$MAIN_SCRIPT" || fail "dump_logs does not redact"
ok "script_masks_secrets_in_actions"

echo "All governed-query self-tests passed."
