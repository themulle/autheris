#!/usr/bin/env bash
# Argument-validation tests for run_audit_lock.sh. Every case must exit 2 before any container starts.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN="$SCRIPT_DIR/../run_audit_lock.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Fail closed if validation ever reached docker: shadow it with a binary that records the call.
mkdir -p "$TMP_DIR/bin"
printf '#!/bin/sh\necho called >> "%s/docker-called"\nexit 99\n' "$TMP_DIR" > "$TMP_DIR/bin/docker"
chmod +x "$TMP_DIR/bin/docker"
export PATH="$TMP_DIR/bin:$PATH"

GOOD=(--replicas 3 --rate 20 --duration 300 --warmup 60 --scenario baseline)

expect_exit() {
  local expected="$1" label="$2"; shift 2
  set +e; bash "$RUN" "$@" >/dev/null 2>&1; local rc=$?; set -e
  [ "$rc" -eq "$expected" ] || { echo "FAIL [$label]: expected exit $expected, got $rc" >&2; exit 1; }
  echo "OK [$label]"
}
with() { # with <flag> <value>: GOOD args with one flag replaced
  local flag="$1" value="$2" out=() i=0
  while [ $i -lt ${#GOOD[@]} ]; do
    if [ "${GOOD[$i]}" = "$flag" ]; then out+=("$flag" "$value"); else out+=("${GOOD[$i]}" "${GOOD[$((i+1))]}"); fi
    i=$((i+2))
  done
  printf '%s\0' "${out[@]}"
}
run_with() { # run_with <label> <flag> <value> [extra args...]
  local label="$1" flag="$2" value="$3"; shift 3
  local args=()
  while IFS= read -r -d '' a; do args+=("$a"); done < <(with "$flag" "$value")
  expect_exit 2 "$label" "${args[@]}" "$@" --check-args
}

expect_exit 0 "accepts_valid_arguments" "${GOOD[@]}" --check-args
expect_exit 0 "accepts_slow_tx_with_valid_hold" "${GOOD[@]/baseline/slow-tx}" --hold-ms 2000 --hold-every-s 10 --check-args

for v in 0 4 abc "" "1 2" -1 01x; do run_with "rejects_replicas_0_4_and_nonnumeric [$v]" --replicas "$v"; done
for v in 'x;rm -rf /' '$(id)' '`id`' '20|cat' '20&' '2 0' 0 1001 -5 ''; do run_with "rejects_shell_metacharacters_in_rate [$v]" --rate "$v"; done
for v in 29 3601 abc 5; do run_with "rejects_duration_[$v]" --duration "$v"; done
for v in 601 abc -1; do run_with "rejects_warmup_[$v]" --warmup "$v"; done
for v in unknown 'baseline;id' '' BASELINE both; do run_with "rejects_unknown_scenario [$v]" --scenario "$v"; done
for v in 10000 10001 99999 abc -1 '5;id' 0; do
  expect_exit 2 "rejects_holdms_ge_10000 [$v]" "${GOOD[@]/baseline/slow-tx}" --hold-ms "$v" --check-args
done
expect_exit 2 "rejects_unknown_flag" "${GOOD[@]}" --bogus 1 --check-args
expect_exit 2 "rejects_out_dir_traversal" "${GOOD[@]}" --out ../../etc --check-args
expect_exit 2 "rejects_out_dir_with_metacharacters" "${GOOD[@]}" --out 'x;id' --check-args
expect_exit 2 "rejects_missing_required_argument" --replicas 3 --check-args

if [ -e "$TMP_DIR/docker-called" ]; then
  echo "FAIL: docker was invoked during argument validation" >&2
  exit 1
fi
echo "All run_audit_lock argument-validation tests passed."
