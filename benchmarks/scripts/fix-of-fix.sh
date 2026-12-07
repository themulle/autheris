#!/usr/bin/env bash
# ==============================================================================
# Fix-of-fix ratio (issue #1589): share of merged PRs per release that remediate
# a defect introduced by a recent change.
#
# Usage: fix-of-fix.sh [--last K] [--lookback N] [--tags "t1 t2 ..."]
#                      [--exclude PATTERN]... [--offline]
#                      [--repo-dir DIR] [--out-dir DIR]
#   --last      report the last K releases (default 2, range 1..20)
#   --lookback  previous releases whose changes count as "recent" (default 2, range 1..10)
#   --tags      release tags, ordered oldest to newest (overrides the gh release list)
#   --exclude   path pattern left out of the heuristic (repeatable; trailing "/" = directory
#               prefix, otherwise a shell glob in which "*" also matches "/")
#   --offline   never call gh (requires --tags); rule A can then not be satisfied
#   --repo-dir  git repository to analyse (default: this repository)
#   --out-dir   result directory (default: benchmarks/results; a symlink is refused
#               unless its target lies under this repository)
# Environment: FOF_GH_FIXTURE=<json file> replaces every gh call (tests only).
#
# Rule A (explicit): the PR, or one of its issues, carries the label "regression"
#   and a "Regression-of: #N" / "regression from #N" line exists.
# Rule B (heuristic): a fix PR changes lines that were last modified by a PR merged
#   in the lookback window and that does not share an issue with the fix PR.
# The script only reads: git history plus "gh release list", "gh pr list" and
# "gh issue list". PR and issue text never reaches the result file, only numbers.
# ==============================================================================
set -euo pipefail

die() {
  echo "fix-of-fix: $*" >&2
  exit 2
}

LAST=2
LOOKBACK=2
TAGS_ARG=""
TAGS_GIVEN=0
OFFLINE=0
OUT_DIR_GIVEN=0
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_DIR="$ROOT"
OUT_DIR="$ROOT/benchmarks/results"
EXCLUDES=()
DEFAULT_EXCLUDES=('tests/' 'docs/' 'benchmarks/' '.github/' '*.md' '*packages.lock.json' '*baseline*.txt')
EXCLUDES_GIVEN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --last | --lookback | --tags | --exclude | --repo-dir | --out-dir)
      [ "$#" -ge 2 ] || die "$1 needs a value"
      case "$1" in
        --last) LAST="$2" ;;
        --lookback) LOOKBACK="$2" ;;
        --tags) TAGS_ARG="$2"; TAGS_GIVEN=1 ;;
        --exclude)
          case "$2" in -* | "") die "--exclude pattern must not be empty or start with '-'" ;; esac
          EXCLUDES+=("$2"); EXCLUDES_GIVEN=1
          ;;
        --repo-dir) REPO_DIR="$2" ;;
        --out-dir) OUT_DIR="$2"; OUT_DIR_GIVEN=1 ;;
      esac
      shift 2
      ;;
    --offline)
      OFFLINE=1
      shift
      ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ "$EXCLUDES_GIVEN" -eq 1 ] || EXCLUDES=("${DEFAULT_EXCLUDES[@]}")

[[ "$LAST" =~ ^[0-9]{1,3}$ ]] && [ "$LAST" -ge 1 ] && [ "$LAST" -le 20 ] || die "--last must be an integer between 1 and 20"
[[ "$LOOKBACK" =~ ^[0-9]{1,3}$ ]] && [ "$LOOKBACK" -ge 1 ] && [ "$LOOKBACK" -le 10 ] || die "--lookback must be an integer between 1 and 10"
[ "$OFFLINE" -eq 0 ] || [ "$TAGS_GIVEN" -eq 1 ] || die "--offline requires --tags"

export GIT_OPTIONAL_LOCKS=0
[ -d "$REPO_DIR" ] || die "--repo-dir is not a directory"
git -C "$REPO_DIR" rev-parse --git-dir >/dev/null 2>&1 || die "--repo-dir is not a git repository"
g() { git -C "$REPO_DIR" -c core.fsmonitor=false --literal-pathspecs "$@"; }

# Fixture seam (tests only) and CI guard.
FIXTURE=""
if [ "$OFFLINE" -eq 0 ] && [ -n "${FOF_GH_FIXTURE:-}" ]; then
  FIXTURE="$FOF_GH_FIXTURE"
  [ -f "$FIXTURE" ] && [ ! -L "$FIXTURE" ] || die "FOF_GH_FIXTURE must be a regular file"
  jq -e 'type == "object"' "$FIXTURE" >/dev/null 2>&1 || die "FOF_GH_FIXTURE is not a valid JSON object"
  if { [ "${CI:-}" = "true" ] || [ -n "${GITHUB_ACTIONS:-}" ]; } && [ "$OUT_DIR_GIVEN" -eq 0 ]; then
    die "FOF_GH_FIXTURE is refused in CI unless --out-dir is given"
  fi
  echo "WARNING: using FOF_GH_FIXTURE; the result is marked as fixture data" >&2
fi
if [ "$OFFLINE" -eq 0 ] && [ -z "$FIXTURE" ]; then
  command -v gh >/dev/null 2>&1 || die "gh is required (use --offline with --tags to run without it)"
fi

# Output directory: created, resolved, symlink escape refused.
if [ -L "$OUT_DIR" ]; then
  link_target="$(cd "$OUT_DIR" 2>/dev/null && pwd -P)" || die "--out-dir symlink does not resolve"
  case "$link_target/" in
    "$ROOT"/*) ;;
    *) die "--out-dir is a symlink outside the repository" ;;
  esac
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd -P)"

WORK=""
OUT_TMP=""
cleanup() {
  [ -z "$OUT_TMP" ] || rm -f -- "$OUT_TMP"
  [ -z "$WORK" ] || rm -rf -- "$WORK"
}
trap cleanup EXIT INT TERM
WORK="$(mktemp -d)"

# Safety caps per fix (blame work). The environment may only lower them (tests).
MAX_BLAME_FILES=200
MAX_HUNKS=5000
cap_override() {
  local name="$1" default="$2" val="${!1:-}"
  [ -n "$val" ] || { echo "$default"; return; }
  [[ "$val" =~ ^[0-9]{1,4}$ ]] && [ "$val" -ge 1 ] && [ "$val" -le "$default" ] || die "$name must be an integer between 1 and $default"
  echo "$val"
}
MAX_BLAME_FILES="$(cap_override FOF_MAX_BLAME_FILES 200)"
MAX_HUNKS="$(cap_override FOF_MAX_HUNKS 5000)"

TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'

# gh_list <limit> <args...>: one fail-closed gh listing, JSON array on stdout.
gh_list() {
  local limit="$1" out
  shift
  out="$(timeout 120 gh "$@" 2>/dev/null)" || die "gh $1 $2 failed"
  printf '%s' "$out" | jq -e 'type == "array"' >/dev/null 2>&1 || die "gh $1 $2 returned invalid JSON"
  [ "$(printf '%s' "$out" | jq 'length')" -lt "$limit" ] || die "gh $1 $2 reached its limit of $limit; result may be truncated"
  printf '%s' "$out"
}

# Load gh data (or the fixture) into $WORK/{releases,prs,issues}.json.
EXPLICIT_SOURCE="commit-body"
if [ "$OFFLINE" -eq 0 ]; then
  if [ -n "$FIXTURE" ]; then
    EXPLICIT_SOURCE="fixture"
    jq -c '.releases // []' "$FIXTURE" >"$WORK/releases.json"
    jq -c '.prs // []' "$FIXTURE" >"$WORK/prs.json"
    jq -c '.issues // []' "$FIXTURE" >"$WORK/issues.json"
  else
    EXPLICIT_SOURCE="gh"
    gh_list 100 release list --exclude-drafts --exclude-pre-releases --limit 100 --json tagName,publishedAt >"$WORK/releases.json"
    gh_list 1000 pr list --state merged --label regression --limit 1000 --json number,labels,body >"$WORK/prs.json"
    gh_list 1000 issue list --state all --label regression --limit 1000 --json number,labels,body >"$WORK/issues.json"
  fi
else
  echo '[]' >"$WORK/prs.json"
  echo '[]' >"$WORK/issues.json"
fi

# Ordered tags, oldest to newest.
TAGS=()
if [ "$TAGS_GIVEN" -eq 1 ]; then
  read -r -a TAGS <<<"$TAGS_ARG"
else
  tag_lines="$(jq -r 'sort_by(.publishedAt) | .[].tagName' "$WORK/releases.json")"
  if [ -n "$tag_lines" ]; then
    # Only semver release tags take part; other gh releases (for example "nightly") are skipped.
    while IFS= read -r t; do
      if [[ "$t" =~ $TAG_RE ]]; then TAGS+=("$t"); fi
    done <<<"$tag_lines"
  fi
fi
[ "${#TAGS[@]}" -ge 2 ] || die "need at least two release tags"
declare -A TAG_SHA
for t in "${TAGS[@]}"; do
  [[ "$t" =~ $TAG_RE ]] || die "invalid tag name"
  TAG_SHA[$t]="$(g rev-parse --verify --quiet "refs/tags/$t^{commit}")" || die "tag $t not found locally (fetch tags first)"
done
N_TAGS="${#TAGS[@]}"
FIRST=$((N_TAGS - LAST))
[ "$FIRST" -ge 1 ] || die "--last $LAST needs $((LAST + 1)) release tags, got $N_TAGS"

# Commit table over the widest window: PR number, issues and link lines per commit.
MIN_WS=$((FIRST - 1 - LOOKBACK))
[ "$MIN_WS" -ge 0 ] || MIN_WS=0
declare -A PR_OF ISSUES_OF_PR LINKS_OF SUBJECT_OF
extract_links() {
  # Digits only, at most 9 digits; the text itself is never kept.
  printf '%s\n' "$1" | grep -oiE '^[[:space:]]*Regression-of:[[:space:]]*#[0-9]{1,9}([^0-9]|$)|regression from #[0-9]{1,9}([^0-9]|$)' | grep -oE '[0-9]+' | sort -u || true
}
g log --first-parent -z --format='%H%x1f%s%x1f%b' "${TAG_SHA[${TAGS[$MIN_WS]}]}..${TAG_SHA[${TAGS[$((N_TAGS - 1))]}]}" >"$WORK/log.out" || die "git log failed"
while IFS= read -r -d '' rec; do
  sha="${rec%%$'\x1f'*}"
  rest="${rec#*$'\x1f'}"
  subj="${rest%%$'\x1f'*}"
  body="${rest#*$'\x1f'}"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || continue
  SUBJECT_OF[$sha]="$subj"
  if [[ "$subj" =~ \(#([0-9]{1,9})\)[[:space:]]*$ ]]; then
    pr="${BASH_REMATCH[1]}"
    PR_OF[$sha]="$pr"
    stripped="${subj%\(#"$pr"\)*}"
    iss="$(printf '%s' "$stripped" | grep -oE '#[0-9]{1,9}' | tr -d '#' | sort -u | tr '\n' ' ' || true)"
    ISSUES_OF_PR[$pr]="${ISSUES_OF_PR[$pr]:-} $iss"
    LINKS_OF[$sha]="$(extract_links "$body" | tr '\n' ' ')"
  fi
done <"$WORK/log.out"

# Label and link data from gh: "<kind> <number> <labelled 0|1> <links...>" lines.
declare -A LABELLED LINKS
{
  jq -r --arg kind pr '.[] | select((.number | type) == "number") |
    [$kind, (.number | tostring), (if any(.labels[]?; .name == "regression") then "1" else "0" end),
     ([ (.body // "") | match("(?i)(?:^|\\n)\\s*Regression-of:\\s*#([0-9]{1,9})(?![0-9])|regression from #([0-9]{1,9})(?![0-9])"; "g") | .captures[] | select(.string != null) | .string ] | unique | join(" "))] | @tsv' "$WORK/prs.json"
  jq -r --arg kind issue '.[] | select((.number | type) == "number") |
    [$kind, (.number | tostring), (if any(.labels[]?; .name == "regression") then "1" else "0" end),
     ([ (.body // "") | match("(?i)(?:^|\\n)\\s*Regression-of:\\s*#([0-9]{1,9})(?![0-9])|regression from #([0-9]{1,9})(?![0-9])"; "g") | .captures[] | select(.string != null) | .string ] | unique | join(" "))] | @tsv' "$WORK/issues.json"
} >"$WORK/labels.tsv" || die "could not parse gh data"
while IFS=$'\t' read -r kind num lab links; do
  [[ "$num" =~ ^[0-9]{1,9}$ ]] || continue
  LABELLED["$kind:$num"]="$lab"
  LINKS["$kind:$num"]="$links"
done <"$WORK/labels.tsv"

is_excluded() {
  local path="$1" pat
  for pat in "${EXCLUDES[@]}"; do
    case "$pat" in
      */) [[ "$path" == "$pat"* ]] && return 0 ;;
      *) [[ "$path" == $pat ]] && return 0 ;;
    esac
  done
  return 1
}

FIX_RE='^(fix|revert)(\([^)]*\))?!?:[[:space:]]'

# Rule B scan for one fix commit. Sets H_LINES (pr -> lines), H_TRUNC, H_SAME.
declare -A H_LINES
H_TRUNC=false
H_SAME=0
heuristic_scan() {
  local fix="$1" ws="$2" fixpr="$3"
  H_LINES=()
  H_TRUNC=false
  H_SAME=0
  local nfiles=0 nhunks=0 tok status old new hunk a b line cur sha pr
  g diff -z --raw -M --no-ext-diff --no-textconv "$fix^" "$fix" >"$WORK/raw.out" || die "git diff failed for a fix commit"
  while IFS= read -r -d '' tok <&3; do
    status="${tok##* }"
    case "$status" in
      R* | C*)
        IFS= read -r -d '' old <&3
        IFS= read -r -d '' new <&3
        ;;
      *)
        IFS= read -r -d '' old <&3
        new="$old"
        ;;
    esac
    case "$status" in M* | R* | D* | T*) ;; *) continue ;; esac
    is_excluded "$old" && continue
    is_excluded "$new" && continue
    nfiles=$((nfiles + 1))
    if [ "$nfiles" -gt "$MAX_BLAME_FILES" ]; then
      H_TRUNC=true
      break
    fi
    local largs=()
    g diff -U0 --no-ext-diff --no-textconv --no-color -M "$fix^" "$fix" -- "$old" "$new" >"$WORK/hunks.out" || die "git diff failed for a fix commit"
    while IFS= read -r hunk; do
      [[ "$hunk" =~ ^@@\ -([0-9]+)(,([0-9]+))?\  ]] || continue
      a="${BASH_REMATCH[1]}"
      b="${BASH_REMATCH[3]:-1}"
      [ "$b" -gt 0 ] || continue
      nhunks=$((nhunks + 1))
      if [ "$nhunks" -gt "$MAX_HUNKS" ]; then
        H_TRUNC=true
        break 2
      fi
      largs+=(-L "$a,+$b")
    done <"$WORK/hunks.out"
    [ "${#largs[@]}" -gt 0 ] || continue
    # One blame per file, restricted to the old-side hunk ranges.
    declare -A bound=() count=()
    cur=""
    g blame --porcelain -w --first-parent "${largs[@]}" "$ws..$fix^" -- "$old" >"$WORK/blame.out" || die "git blame failed for a fix commit"
    while IFS= read -r line; do
      if [[ "$line" =~ ^([0-9a-f]{40})\ [0-9]+\ [0-9]+ ]]; then
        cur="${BASH_REMATCH[1]}"
      elif [ "$line" = "boundary" ]; then
        bound[$cur]=1
      elif [[ "$line" == $'\t'* ]]; then
        count[$cur]=$((${count[$cur]:-0} + 1))
      fi
    done <"$WORK/blame.out"
    for sha in "${!count[@]}"; do
      [ -z "${bound[$sha]:-}" ] || continue
      pr="${PR_OF[$sha]:-}"
      [ -n "$pr" ] || continue
      [ "$pr" != "$fixpr" ] || continue
      H_LINES[$pr]=$((${H_LINES[$pr]:-0} + count[$sha]))
    done
    unset bound count
  done 3<"$WORK/raw.out"
}

share_issue() {
  # 0 when the two PRs share an issue number.
  local i j
  for i in ${ISSUES_OF_PR[$1]:-}; do
    for j in ${ISSUES_OF_PR[$2]:-}; do
      [ "$i" != "$j" ] || return 0
    done
  done
  return 1
}

DATE="$(date -u +%Y-%m-%d)"
SHA7="$(g rev-parse --short=7 HEAD)"
[[ "$SHA7" =~ ^[0-9a-f]{7}$ ]] || die "could not determine a 7-character commit sha"

for ((k = FIRST; k < N_TAGS; k++)); do
  tag="${TAGS[$k]}"
  prev="${TAGS[$((k - 1))]}"
  ws_idx=$((k - 1 - LOOKBACK))
  ws_trunc=false
  if [ "$ws_idx" -lt 0 ]; then
    ws_idx=0
    ws_trunc=true
  fi
  ws_tag="${TAGS[$ws_idx]}"
  ws_sha="${TAG_SHA[$ws_tag]}"
  merged=0 fixes=0 unattributed=0 same_total=0 n_exp=0 n_heu=0
  g rev-list --first-parent --reverse "${TAG_SHA[$prev]}..${TAG_SHA[$tag]}" >"$WORK/commits.out" || die "git rev-list failed"
  pairs_file="$WORK/pairs-$k.jsonl"
  : >"$pairs_file"
  truncated_fixes=""
  while IFS= read -r commit; do
    [ -n "$commit" ] || continue
    pr="${PR_OF[$commit]:-}"
    if [ -z "$pr" ]; then
      unattributed=$((unattributed + 1))
      continue
    fi
    merged=$((merged + 1))
    subj="${SUBJECT_OF[$commit]}"
    is_fix=0
    if [[ "$subj" =~ $FIX_RE ]] || [[ "$subj" == 'Revert "'* ]]; then
      is_fix=1
      fixes=$((fixes + 1))
    fi

    # Rule A.
    labelled="${LABELLED[pr:$pr]:-0}"
    links="${LINKS[pr:$pr]:-} ${LINKS_OF[$commit]:-}"
    for iss in ${ISSUES_OF_PR[$pr]:-}; do
      [ "${LABELLED[issue:$iss]:-0}" != "1" ] || labelled=1
      links="$links ${LINKS[issue:$iss]:-}"
    done
    link_list="$(tr -s ' ' '\n' <<<"$links" | grep -E '^[0-9]{1,9}$' | sort -un | tr '\n' ' ' || true)"
    if [ "$labelled" = "1" ] && [ -n "$link_list" ]; then
      n_exp=$((n_exp + 1))
      jq -cn --argjson fix_pr "$pr" --arg fix_sha "${commit:0:7}" --arg refs "$link_list" \
        '{fix_pr: $fix_pr, fix_sha: $fix_sha, rule: "explicit", confidence: "explicit",
          introducing: ($refs | split(" ") | map(select(. != "") | {ref: tonumber}))}' >>"$pairs_file"
      continue
    fi

    # Rule B.
    [ "$is_fix" -eq 1 ] || continue
    heuristic_scan "$commit" "$ws_sha" "$pr"
    intro=""
    for ipr in "${!H_LINES[@]}"; do
      if share_issue "$pr" "$ipr"; then
        same_total=$((same_total + 1))
      else
        intro+="$ipr"$'\t'"${H_LINES[$ipr]}"$'\n'
      fi
    done
    [ "$H_TRUNC" = "false" ] || truncated_fixes+="$pr "
    if [ -n "$intro" ]; then
      n_heu=$((n_heu + 1))
      printf '%s' "$intro" | jq -Rcn --argjson fix_pr "$pr" --arg fix_sha "${commit:0:7}" --argjson trunc "$H_TRUNC" \
        '[inputs | select(length > 0) | split("\t") | {pr: (.[0] | tonumber), lines: (.[1] | tonumber)}] as $i
         | {fix_pr: $fix_pr, fix_sha: $fix_sha, rule: "heuristic", confidence: "heuristic", truncated: $trunc, introducing: ($i | sort_by(.pr))}' >>"$pairs_file"
    fi
  done <"$WORK/commits.out"

  total=$((n_exp + n_heu))
  ratio="$(awk -v a="$total" -v b="$merged" 'BEGIN { printf "%.4f", (b == 0 ? 0 : a / b) }')"
  ratio_fixes="$(awk -v a="$total" -v b="$fixes" 'BEGIN { printf "%.4f", (b == 0 ? 0 : a / b) }')"
  jq -n --arg tag "$tag" --arg range "$prev..$tag" --arg ws "$ws_tag" --argjson wt "$ws_trunc" \
    --argjson merged "$merged" --argjson fixes "$fixes" --argjson unattr "$unattributed" --argjson same "$same_total" \
    --argjson exp "$n_exp" --argjson heu "$n_heu" --argjson total "$total" \
    --argjson ratio "$ratio" --argjson ratio_fixes "$ratio_fixes" \
    --arg trunc_fixes "$truncated_fixes" --slurpfile pairs "$pairs_file" \
    '{tag: $tag, value: {range: $range, window_start: $ws, window_truncated: $wt,
      merged_prs: $merged, fix_prs: $fixes, unattributed_commits: $unattr, excluded_same_issue: $same,
      fix_of_fix: {total: $total, explicit: $exp, heuristic: $heu},
      ratio: $ratio, ratio_of_fixes: $ratio_fixes,
      truncated_fixes: ($trunc_fixes | split(" ") | map(select(. != "") | tonumber)),
      pairs: $pairs}}' >"$WORK/value-$(printf %02d "$k").json"
done

SUFFIX=""
[ "$EXPLICIT_SOURCE" != "fixture" ] || SUFFIX="-fixture"
OUT_FILE="$OUT_DIR/fix-of-fix-$DATE-$SHA7$SUFFIX.json"
if [ -e "$OUT_FILE" ] && [ ! -f "$OUT_FILE" ]; then
  die "refusing to overwrite a non-regular file"
fi

OS_VAL="$(uname -s 2>/dev/null || echo unknown)"
ARCH_VAL="$(uname -m 2>/dev/null || echo unknown)"
CPUS_VAL="$(nproc 2>/dev/null || echo 0)"
METHOD="bash benchmarks/scripts/fix-of-fix.sh --last $LAST --lookback $LOOKBACK"
EXCLUDES_JSON="$(printf '%s\n' "${EXCLUDES[@]}" | jq -R . | jq -cs .)"
TAGS_JSON="$(printf '%s\n' "${TAGS[@]}" | jq -R . | jq -cs .)"

jq -s 'map({(.tag): .value}) | add' "$WORK"/value-*.json >"$WORK/values.json" || die "could not assemble results"
OUT_TMP="$(mktemp "$OUT_DIR/.fix-of-fix.XXXXXX")"
jq -n \
  --arg date "$DATE" --arg sha "$SHA7" --arg os "$OS_VAL" --arg arch "$ARCH_VAL" --argjson cpus "${CPUS_VAL:-0}" \
  --argjson lookback "$LOOKBACK" --argjson tags "$TAGS_JSON" --arg source "$EXPLICIT_SOURCE" --argjson excludes "$EXCLUDES_JSON" \
  --arg method "$METHOD" --slurpfile values "$WORK/values.json" \
  '{metric: "fix-of-fix", date: $date, sha: $sha, host: {os: $os, arch: $arch, cpus: $cpus},
    parameters: {lookback_releases: $lookback, release_tags: $tags, explicit_source: $source, excludes: $excludes},
    values: $values[0], method: $method}' >"$OUT_TMP"
jq -e . "$OUT_TMP" >/dev/null
chmod 644 "$OUT_TMP"
mv -f -- "$OUT_TMP" "$OUT_FILE"
OUT_TMP=""
echo "Results written to: $OUT_FILE"
