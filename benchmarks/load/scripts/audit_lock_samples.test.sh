#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
. "$SCRIPT_DIR/audit_lock_samples.sh"
t() { # t <expect: 0|1> <label> <count> <window>
  local rc=0; samples_sufficient "$3" "$4" || rc=$?
  [ "$rc" -eq "$1" ] || { echo "FAIL [$2]" >&2; exit 1; }
  echo "OK [$2]"
}
t 1 "samples_empty_table_is_insufficient" 0 300
t 1 "samples_below_half_is_insufficient" 1499 300
t 0 "samples_at_half_is_sufficient" 1500 300
t 0 "samples_full_is_sufficient" 2990 300
t 1 "samples_nonnumeric_is_insufficient" abc 300
echo "All audit_lock_samples tests passed."
