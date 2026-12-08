#!/usr/bin/env bash
# Static (grep-based) guards for the audit-chain lock load test harness. No containers.
# Usage: audit_lock_static_check.sh [repo-root]
set -uo pipefail

ROOT="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
WF="$ROOT/.github/workflows/audit-chain-load.yml"
COMPOSE="$ROOT/benchmarks/load/docker/docker-compose.audit-lock.yml"
LOAD="$ROOT/benchmarks/load"
failures=0

pass() { echo "OK [$1]"; }
fail() { echo "FAIL [$1]: $2" >&2; failures=$((failures + 1)); }
check() { # check <name> <command...>: pass when the command succeeds
  local name="$1"; shift
  if "$@"; then pass "$name"; else fail "$name" "check did not hold"; fi
}

[ -f "$WF" ] || { fail workflow_exists "$WF missing"; }
[ -f "$COMPOSE" ] || { fail compose_exists "$COMPOSE missing"; }

# --- workflow ---------------------------------------------------------------
only_dispatch() {
  local keys
  keys="$(awk '/^on:/{f=1;next} f && /^[^ #]/{f=0} f && /^  [A-Za-z_]+:/{sub(/^  /,""); sub(/:.*/,""); print}' "$WF")"
  [ "$keys" = "workflow_dispatch" ]
}
check workflow_has_only_workflow_dispatch only_dispatch

# An expression on workflow inputs or event data may only appear as a step env assignment, never inside a run body.
no_inputs_in_run() {
  awk '
    /^[[:space:]]*(- )?run:/ {
      match($0, /^[[:space:]]*(- )?/); indent = RLENGTH; inrun = 1
      if ($0 ~ /\$\{\{[[:space:]]*(inputs\.|github\.event\.|github\.head_ref)/) bad = 1
      if ($0 !~ /run:[[:space:]]*[|>]/) inrun = 0
      next
    }
    inrun {
      match($0, /^[[:space:]]*/)
      if (RLENGTH <= indent && $0 !~ /^[[:space:]]*$/) { inrun = 0; next }
      if ($0 ~ /\$\{\{[[:space:]]*(inputs\.|github\.event\.|github\.head_ref)/) bad = 1
    }
    END { exit bad }
  ' "$WF"
}
check workflow_no_inputs_expression_in_run_blocks no_inputs_in_run

actions_pinned() {
  local uses
  uses="$(grep -E '^\s*(-\s*)?uses:' "$WF" || true)"
  [ -n "$uses" ] || return 1
  ! printf '%s\n' "$uses" | grep -Ev 'uses:\s*[A-Za-z0-9._/-]+@[0-9a-f]{40}\s+#\s*v?[0-9]'
}
check workflow_actions_pinned_by_40hex_sha actions_pinned

check workflow_permissions_empty_top_level grep -qE '^permissions:\s*\{\}\s*$' "$WF"
check workflow_job_permissions_contents_read_only bash -c "grep -A2 -E '^    permissions:' '$WF' | grep -q 'contents: read' && ! grep -E '^\s+(contents|issues|pull-requests|actions|packages|id-token): write' '$WF'"
check workflow_has_timeout bash -c "grep -qE '^    timeout-minutes: ([1-9]|[1-9][0-9]|1[01][0-9]|120)\s*$' '$WF'"
check workflow_no_secrets_ref bash -c "! grep -E '\$\{\{\s*secrets\.|GITHUB_TOKEN|github\.token' '$WF'"
check workflow_persist_credentials_false grep -q 'persist-credentials: false' "$WF"
check workflow_artifact_glob_allowlisted bash -c "grep -q 'audit-chain-load-\*.json' '$WF' && ! grep -E '^\s+path:.*(\.log|\*\*|results/\*\s*$)' '$WF'"

# --- compose ----------------------------------------------------------------
ports_loopback() {
  local ports
  ports="$(grep -E '^\s*-\s*"?[0-9${][^"]*:[0-9-]+:[0-9]+"?\s*$' "$COMPOSE" || true)"
  [ -n "$ports" ] || return 1
  ! printf '%s\n' "$ports" | grep -Ev '"127\.0\.0\.1:[0-9-]+:[0-9]+"'
}
check compose_ports_bound_to_127_0_0_1 ports_loopback
check compose_no_wildcard_bind bash -c "! grep -E '0\.0\.0\.0|GATEWAY_BIND_IP|DB_BIND_IP' '$COMPOSE'"

audit_keys_allowlisted() {
  local keys
  keys="$(grep -rhoE --exclude=audit_lock_static_check.sh --exclude='*.test.sh' 'Audit__[A-Za-z0-9_]+|AuditHmac[A-Za-z0-9_]*' "$COMPOSE" "$LOAD/run_audit_lock.sh" "$LOAD/scripts" "$LOAD/configs/audit-lock" "$WF" 2>/dev/null | sort -u || true)"
  local allowed=$'Audit__FailReadinessOnChainViolation\nAudit__VerifyHashChainEnabled\nAuditHmacKeyVaultRef'
  local unexpected
  unexpected="$(printf '%s\n' "$keys" | grep -vxF -f <(printf '%s\n' "$allowed") || true)"
  [ -z "$unexpected" ]
}
check compose_audit_keys_allowlist audit_keys_allowlisted
check compose_audit_not_disabled bash -c "! grep -iE 'Audit__[A-Za-z]*(Enabled|FailOpen|Disable)[A-Za-z]*:\s*\"?(false|true)' '$COMPOSE' | grep -vE 'VerifyHashChainEnabled'"
check compose_verifier_fails_readiness grep -q 'Gateway__Audit__FailReadinessOnChainViolation: "true"' "$COMPOSE"
check compose_no_literal_default_tenant bash -c "! grep -E '\"default\"|: default\s*$' '$COMPOSE'"

# --- scripts ----------------------------------------------------------------
check install_k6_has_sha256_check bash -c "grep -q 'sha256sum -c' '$LOAD/scripts/install_k6.sh' && grep -qE 'K6_SHA256=\"[0-9a-f]{64}\"' '$LOAD/scripts/install_k6.sh' && ! grep -E 'curl[^|]*\|\s*(ba)?sh|apt-get|/latest|releases/latest' '$LOAD/scripts/install_k6.sh'"

no_set_x() {
  local files=("$LOAD/run_audit_lock.sh" "$LOAD/scripts/install_k6.sh" "$LOAD"/scripts/audit_lock_*.sh "$LOAD/scripts/lib_secrets.sh")
  ! grep -nE '^\s*set\s+(-[a-z]*x|-o\s+xtrace)|bash\s+-x|compose[^|]*\sconfig(\s|$)' "${files[@]}" | grep -v 'audit_lock_static_check.sh'
}
check no_set_x_in_bench_scripts no_set_x

check hmac_key_not_echoed bash -c "! grep -nE '(echo|printf|cat)[^#]*(BENCH_AUDIT_HMAC_KEY|BENCH_DB_PASSWORD)' '$LOAD/run_audit_lock.sh' | grep -vE 'printf .%s=%s' "
check sampler_not_in_governance_db bash -c "! grep -qi 'governance' '$LOAD/configs/audit-lock/lock_sampler.sql' && ! grep -qi 'governance' '$LOAD/configs/audit-lock/slow_tx_holder.sql'"

if [ "$failures" -ne 0 ]; then
  echo "$failures static check(s) failed" >&2
  exit 1
fi
echo "All audit-chain load static checks passed."
