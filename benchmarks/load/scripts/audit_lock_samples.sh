#!/usr/bin/env bash
# Sourced by run_audit_lock.sh. Sanity check of the lock-sampler output.

# samples_sufficient <sample-count> <window-seconds>: succeeds when the measurement window holds at least
# half of the samples a 100 ms sampler would produce (an empty or truncated sample set must not read as "no lock waits").
samples_sufficient() {
  [[ "$1" =~ ^[0-9]+$ ]] && [[ "$2" =~ ^[0-9]+$ ]] || return 1
  [ "$1" -ge $(( $2 * 10 / 2 )) ] && [ "$1" -gt 0 ]
}
