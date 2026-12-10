#!/usr/bin/env bash
# Issue #388 (I388-SC-02): released governance schema artefacts are append-only against the target branch.
#   - migration steps (Persistence/Migrations/Steps/**), the governance base SQL (Persistence/Migrations/Base/**), the retired
#     *BaselineSchema.cs files and the v0001 shape snapshots may be added but never modified, deleted or renamed;
#   - the goldens (Golden/GovernanceBaseline/*, Golden/GovernanceSteps/*) may only grow: the base content must stay a byte prefix.
# One-time re-baseline epoch (governance_base_v3, issue #1785): the rule is active only while the diff ADDS the base-v3 golden and that file
# does not exist at the merge base. It permits exactly: deleting the forward steps of v2, the two v2 base files (Base/governance-base.<engine>.sql)
# and the base-v2 golden, and modifying the two v0001 shape snapshots and the two step checksum goldens. Everything else stays a violation.
# After the merge the golden exists at the merge base, so the rule is inert. (The v2 epoch of #1585 is over and no longer encoded.)
# Usage: check-governance-immutability.sh <base-ref> [head-ref]   (exit 0 = ok, 1 = violation, 2 = usage or git error)
set -euo pipefail

base_ref="${1:-}"
head_ref="${2:-HEAD}"
if [[ -z "$base_ref" ]]; then
  echo "usage: $0 <base-ref> [head-ref]" >&2
  exit 2
fi

merge_base="$(git merge-base "$base_ref" "$head_ref")" || { echo "cannot compute the merge base of $base_ref and $head_ref" >&2; exit 2; }

immutable=(
  'src/Autheris.Infrastructure/Persistence/Migrations/Steps/'
  'src/Autheris.Infrastructure/Persistence/Migrations/Base/'
  'src/Autheris.Infrastructure/Persistence/Migrations/SqliteBaselineSchema.cs'
  'src/Autheris.Infrastructure/Persistence/Migrations/PostgreSqlBaselineSchema.cs'
  'src/Autheris.Infrastructure/Persistence/Migrations/SqlServerBaselineSchema.cs'
  'src/Autheris.Infrastructure/Persistence/Migrations/Shape/governance-shape.sqlite.v0001.json'
  'src/Autheris.Infrastructure/Persistence/Migrations/Shape/governance-shape.postgresql.v0001.json'
  'src/Autheris.Infrastructure/Persistence/Migrations/Shape/governance-shape.sqlserver.v0001.json'
)
append_only=(
  'tests/Autheris.Tests.Architecture/Golden/GovernanceBaseline/'
  'tests/Autheris.Tests.Architecture/Golden/GovernanceSteps/'
)

status=0

base_golden='tests/Autheris.Tests.Architecture/Golden/GovernanceBaseline/base-v3.sha256'
epoch=0
golden_change="$(git diff --no-renames --name-status "$merge_base" "$head_ref" -- "$base_golden" | cut -f1)"
if [[ "$golden_change" == "A" ]] \
  && ! git cat-file -e "$merge_base:$base_golden" 2>/dev/null; then
  epoch=1
fi

# Re-baseline epoch allowlist (inert unless epoch=1). Base/* may only be added, except that the retired v2 base files may be deleted.
epoch_immutable_delete='/Migrations/Steps/(postgresql|sqlserver)/[^/]+$|/Migrations/Base/governance-base\.(postgresql|sqlserver)\.sql$'
epoch_immutable_modify='/Migrations/Shape/governance-shape\.(postgresql|sqlserver)\.v0001\.json$'
epoch_golden_delete='/Golden/GovernanceBaseline/base-v2\.sha256$'
epoch_golden_modify='/Golden/GovernanceSteps/checksums\.(postgresql|sqlserver)\.txt$'

# WP-SIMPL-11: the SQLite governance store is removed on purpose (SEC-SIMPL-05). Its artefacts may be deleted; nothing else is exempt.
sqlite_removed='/Migrations/Steps/sqlite/|/Migrations/SqliteBaselineSchema\.cs$|/Migrations/Shape/governance-shape\.sqlite\.|/Golden/GovernanceSteps/checksums\.sqlite\.txt$'

while IFS=$'\t' read -r change path; do
  [[ -z "${path:-}" ]] && continue
  if [[ "$change" == "D" && "$path" =~ $sqlite_removed ]]; then
    continue
  fi
  if [[ "$epoch" == 1 ]]; then
    if [[ "$change" == "D" && "$path" =~ $epoch_immutable_delete ]]; then
      continue
    fi
    if [[ "$change" == "M" && "$path" =~ $epoch_immutable_modify ]]; then
      continue
    fi
  fi
  if [[ "$change" != "A" ]]; then
    echo "VIOLATION: released governance artefact '$path' was changed ($change); add a new step instead." >&2
    status=1
  fi
done < <(git diff --no-renames --name-status "$merge_base" "$head_ref" -- "${immutable[@]}")

while IFS=$'\t' read -r change path; do
  [[ -z "${path:-}" ]] && continue
  if [[ "$epoch" == 1 ]]; then
    if [[ "$change" == "D" && "$path" =~ $epoch_golden_delete ]]; then
      continue
    fi
    if [[ "$change" == "M" && "$path" =~ $epoch_golden_modify ]]; then
      continue
    fi
  fi
  case "$change" in
    A) ;;
    D)
      if [[ ! "$path" =~ $sqlite_removed ]]; then
        echo "VIOLATION: golden '$path' was deleted or renamed ($change)." >&2
        status=1
      fi
      ;;
    M)
      base_file="$(mktemp)"; head_file="$(mktemp)"
      git show "$merge_base:$path" > "$base_file"
      git show "$head_ref:$path" > "$head_file"
      if [[ "$path" == */Golden/GovernanceBaseline/v1.5.0.sha256 ]]; then
        # the lines of the removed SQLite governance artefacts may disappear; every other released line must stay a byte prefix
        grep -vi 'sqlite' "$base_file" > "$base_file.f" || true
        mv "$base_file.f" "$base_file"
      fi
      size="$(wc -c < "$base_file")"
      if ! cmp -s -n "$size" "$base_file" "$head_file"; then
        echo "VIOLATION: golden '$path' modifies or removes released lines (append-only)." >&2
        status=1
      fi
      rm -f "$base_file" "$head_file"
      ;;
    *)
      echo "VIOLATION: golden '$path' was deleted or renamed ($change)." >&2
      status=1
      ;;
  esac
done < <(git diff --no-renames --name-status "$merge_base" "$head_ref" -- "${append_only[@]}")

exit "$status"
