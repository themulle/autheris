#!/usr/bin/env bash
# ==============================================================================
# Self-test for benchmarks/scripts/fix-of-fix.sh (issue #1589).
# Builds a synthetic git history in a temp dir, fakes gh, needs no network.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT="$SCRIPT_DIR/fix-of-fix.sh"

T="$(mktemp -d)"
cleanup() { rm -rf "$T"; }
trap cleanup EXIT

REPO="$T/repo"
OUT="$T/out"
STUB="$T/stub"
SCRATCH_TMP="$T/tmp"
CWD="$T/cwd"
mkdir -p "$REPO" "$OUT" "$STUB" "$SCRATCH_TMP" "$CWD"

fail() { echo "FAIL [$1]${2:+: $2}" >&2; exit 1; }
pass() { echo "OK [$1]"; }

# ---- synthetic repository ---------------------------------------------------
G() { git -C "$REPO" "$@"; }
G init -q -b main
G config user.name "Test"
G config user.email "test@example.invalid"
G config commit.gpgsign false

# commit <subject> <body> <path> <content> ...  (writes each path with content, one commit)
commit() {
  local subject="$1" body="$2"
  shift 2
  while [ "$#" -gt 0 ]; do
    mkdir -p "$(dirname "$REPO/$1")"
    printf '%b' "$2" >"$REPO/$1"
    G add -A -- "$1"
    shift 2
  done
  G commit -q -m "$subject" -m "$body"
}

WEIRD=$'we ird\nname.txt'

commit "chore: init (#1) (#100)" "" old.txt "old1\nold2\nold3\n" tests/t.txt "t1\n" zz.txt "z1\nz2\n"
G tag v0.1.0
commit "feat(x): ancient feature (#2) (#101)" "" ancient.txt "an1\nan2\nan3\n"
G tag v0.2.0
commit "feat(a): recent feature (#10) (#110)" "" recent.txt "r1\nr2\nr3\n" tests/recent.test.txt "rt1\nrt2\n"
commit "feat(b): second feature (#11) (#111)" "" recent2.txt "s1\ns2\n" "$WEIRD" "w1\nw2\n"
commit "feat(d): staged part one (#20) (#113)" "" staged.txt "st1\nst2\n"
G tag v0.3.0
commit "fix(a): repair recent (#30) (#120)" "" recent.txt "r1\nR2\nr3\n" zz.txt "z1\nZ2\n"
commit "fix(old): repair ancient (#31) (#121)" "" ancient.txt "an1\nAN2\nan3\n"
commit "fix(d): staged part two (#20) (#122)" "" staged.txt "st1\nST2\n"
commit "fix(n): add new file (#32) (#123)" "" new.txt "n1\n"
commit "fix(t): tweak tests (#33) (#124)" "" tests/recent.test.txt "rt1\nRT2\n"
commit "feat(a): extend recent (#34) (#125)" "" recent.txt "r1\nR2\nR3\n"
commit "fix(w): weird file (#35) (#126)" "" "$WEIRD" "W1\nw2\n"
commit "fix(e): labelled regression (#36) (#127)" "" recent.txt "R1\nR2\nR3\n"
commit "fix(l): label without link (#37) (#128)" "" recent2.txt "s1\nS2\n"
commit "fix(k): link without label (#38) (#129)" "" k.txt "k1\n"
commit 'fix: $(touch PWNED) `touch PWNED2` (#5)' "" cmd.txt "c1\n"
commit "fix(i): injection (#39) (#131)" "" inj.txt "i1\n"
commit "chore: tidy without pr reference" "" tidy.txt "t\n"
G tag v0.4.0

TAGS="v0.1.0 v0.2.0 v0.3.0 v0.4.0"

cat >"$T/fixture.json" <<'EOF'
{
  "releases": [
    {"tagName": "v0.4.0", "publishedAt": "2026-04-01T00:00:00Z"},
    {"tagName": "v0.3.0", "publishedAt": "2026-03-01T00:00:00Z"},
    {"tagName": "v0.2.0", "publishedAt": "2026-02-01T00:00:00Z"},
    {"tagName": "v0.1.0", "publishedAt": "2026-01-01T00:00:00Z"}
  ],
  "prs": [
    {"number": 127, "labels": [{"name": "regression"}], "body": "<!-- template comment -->\r\n\r\nRegression-of: #110\r\n"},
    {"number": 128, "labels": [{"name": "regression"}], "body": "no link line here"},
    {"number": 129, "labels": [], "body": "Regression-of: #110"},
    {"number": 131, "labels": [{"name": "regression"}], "body": "Some text\r\nRegression-of: #110\n$(touch BODYPWN) `touch BODYPWN2` SECRETBODYTEXT"}
  ],
  "issues": []
}
EOF

# ---- fake gh ----------------------------------------------------------------
cat >"$STUB/gh" <<'EOF'
#!/usr/bin/env bash
echo "called $*" >>"${GH_MARKER:-/dev/null}"
case "${GH_STUB_MODE:-fail}" in
  fail) exit 1 ;;
  invalid) echo "this is not json"; exit 0 ;;
  limit)
    if [ "$1 $2" = "release list" ]; then
      jq -n '[range(0; 4) | {tagName: ("v0." + (. + 1 | tostring) + ".0"), publishedAt: ("2026-0" + (. + 1 | tostring) + "-01T00:00:00Z")}]'
    else
      jq -n '[range(0; 1000) | {number: ., labels: [], body: ""}]'
    fi
    exit 0
    ;;
  ok)
    if [ "$1 $2" = "release list" ]; then
      jq -n '[range(0; 4) | {tagName: ("v0." + (. + 1 | tostring) + ".0"), publishedAt: ("2026-0" + (. + 1 | tostring) + "-01T00:00:00Z")}] + (if env.GH_STUB_EXTRA == "1" then [{tagName: "nightly", publishedAt: "2027-01-01T00:00:00Z"}] else [] end)'
    else
      echo '[]'
    fi
    exit 0
    ;;
esac
EOF
chmod +x "$STUB/gh"

# PATH without gh: symlink only the tools the script needs.
NOGH="$T/nogh"
mkdir -p "$NOGH"
for c in bash git jq date mktemp rm mv mkdir cat grep sed awk sort tr head wc uname chmod timeout dirname readlink cut basename nproc env tail; do
  p="$(command -v "$c" 2>/dev/null || true)"
  [ -z "$p" ] || ln -sf "$p" "$NOGH/$c"
done

# run <expected-exit> <label> <env...> -- <args...> ; stdout+stderr in $T/last.log
run() {
  local expected="$1" label="$2"
  shift 2
  local envs=()
  while [ "$1" != "--" ]; do envs+=("$1"); shift; done
  shift
  local actual
  set +e
  (cd "$CWD" && env TMPDIR="$SCRATCH_TMP" "${envs[@]}" bash "$SCRIPT" --repo-dir "$REPO" "$@") >"$T/last.log" 2>&1
  actual=$?
  set -e
  [ "$actual" -eq "$expected" ] || { cat "$T/last.log" >&2; fail "$label" "expected exit $expected, got $actual"; }
}

# result file of the newest run in $OUT
result() { ls -1t "$OUT"/fix-of-fix-*.json | head -n 1; }
clean_out() { rm -rf "$OUT"; mkdir -p "$OUT"; }
count_files() { find "$1" -mindepth 1 | wc -l | tr -d ' '; }
jqr() { jq -r "$1" "$(result)"; }

FIX_ENV=(FOF_GH_FIXTURE="$T/fixture.json" CI=)
BASE_ARGS=(--tags "$TAGS" --last 1 --lookback 1 --out-dir "$OUT")

# ---- main scenario ----------------------------------------------------------
run 0 "main scenario" "${FIX_ENV[@]}" -- "${BASE_ARGS[@]}"
R="$(result)"
V='.values["v0.4.0"]'
pair() { jq -c --argjson p "$1" "$V.pairs[] | select(.fix_pr == \$p)" "$R"; }
no_pair() { [ -z "$(pair "$1")" ] || fail "$2" "unexpected pair for fix PR $1"; }

# 1. labelled + link -> explicit, wins over a matching heuristic
[ "$(pair 127 | jq -r .rule)" = "explicit" ] || fail "explicit labelled and linked"
[ "$(pair 127 | jq -r '.introducing[0].ref')" = "110" ] || fail "explicit introducing ref"
[ "$(pair 127 | jq -r .confidence)" = "explicit" ] || fail "explicit confidence"
pass "explicit labelled and linked"
# rule A: link line below other text, CRLF line endings (PR 127 comment+CRLF, PR 131 text+CRLF)
[ "$(pair 131 | jq -r '.introducing[0].ref')" = "110" ] || fail "explicit link not on first line, CRLF"
pass "explicit link on a later line with CRLF endings"

# 2. label without link line -> not explicit, falls through to heuristic
[ "$(pair 128 | jq -r .rule)" = "heuristic" ] || fail "label without link falls through"
[ "$(pair 128 | jq -r '.introducing[0].pr')" = "111" ] || fail "label without link introducing"
pass "label without link is not explicit"

# 2b. link without label -> not explicit
no_pair 129 "link without label is not explicit"
pass "link without label is not explicit"

# 3. heuristic hit on lines of a PR in the previous release
[ "$(pair 120 | jq -r .rule)" = "heuristic" ] || fail "heuristic previous release"
[ "$(pair 120 | jq -r '.introducing[0].pr')" = "110" ] || fail "heuristic introducing pr"
[ "$(pair 120 | jq -r '.introducing[0].lines')" -ge 1 ] || fail "heuristic lines"
[ "$(pair 120 | jq -r .confidence)" = "heuristic" ] || fail "heuristic confidence"
pass "heuristic pair with previous-release PR"

# 4. lines older than the window -> none
no_pair 121 "older than window"
pass "older than window gives no pair"

# 5. new file only -> none
no_pair 123 "new file only"
pass "fix that only adds a file gives no pair"

# 6. tests-only change -> none
no_pair 124 "tests only"
pass "tests-only fix gives no pair"

# 7. feat PR touching recent lines -> not counted
no_pair 125 "feat not counted"
pass "feat PR is not counted"

# 8. same issue -> not counted, tallied
no_pair 122 "same issue"
[ "$(jq -r "$V.excluded_same_issue" "$R")" = "1" ] || fail "same issue tally"
pass "same-issue hit excluded and tallied"

# 9. totals and schema
[ "$(jq -r "$V.merged_prs" "$R")" = "12" ] || fail "merged_prs"
[ "$(jq -r "$V.fix_prs" "$R")" = "11" ] || fail "fix_prs"
[ "$(jq -r "$V.unattributed_commits" "$R")" = "1" ] || fail "unattributed_commits"
[ "$(jq -r "$V.fix_of_fix.total" "$R")" = "5" ] || fail "fix_of_fix total"
[ "$(jq -r "$V.fix_of_fix.explicit" "$R")" = "2" ] || fail "fix_of_fix explicit"
[ "$(jq -r "$V.fix_of_fix.heuristic" "$R")" = "3" ] || fail "fix_of_fix heuristic"
[ "$(jq -r "$V.ratio" "$R")" = "0.4167" ] || fail "ratio" "$(jq -r "$V.ratio" "$R")"
[ "$(jq -r "$V.ratio_of_fixes" "$R")" = "0.4545" ] || fail "ratio_of_fixes"
[ "$(jq -r "$V.range" "$R")" = "v0.3.0..v0.4.0" ] || fail "range"
[ "$(jq -r "$V.window_start" "$R")" = "v0.2.0" ] || fail "window_start"
[[ "$(basename "$R")" =~ ^fix-of-fix-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{7}-fixture\.json$ ]] || fail "result file name" "$(basename "$R")"
jq -e '.metric == "fix-of-fix" and (.sha | test("^[0-9a-f]{7}$")) and (.values | type == "object")' "$R" >/dev/null || fail "schema"
pass "totals, ratios and schema"

# weird file names (space and newline) are handled
[ "$(pair 126 | jq -r '.introducing[0].pr')" = "111" ] || fail "filename_with_spaces_and_newline_in_diff_handled"
pass "filename_with_spaces_and_newline_in_diff_handled"

# command substitution in subject is inert
[ ! -e "$CWD/PWNED" ] && [ ! -e "$CWD/PWNED2" ] && [ ! -e "$REPO/PWNED" ] && [ ! -e "$REPO/PWNED2" ] || fail "commit_subject_with_command_substitution_is_inert" "file created"
jq -e . "$R" >/dev/null || fail "commit_subject_with_command_substitution_is_inert" "invalid JSON"
[ "$(jq -r "$V.fix_prs" "$R")" = "11" ] || fail "commit_subject_with_command_substitution_is_inert" "subject not counted"
pass "commit_subject_with_command_substitution_is_inert"

# PR body injection is inert and not in the output
[ ! -e "$CWD/BODYPWN" ] && [ ! -e "$CWD/BODYPWN2" ] && [ ! -e "$REPO/BODYPWN" ] || fail "pr_body_injection_is_inert_and_not_in_output" "file created"
! grep -q "SECRETBODYTEXT" "$R" "$T/last.log" || fail "pr_body_injection_is_inert_and_not_in_output" "body text leaked"
[ "$(pair 131 | jq -r .rule)" = "explicit" ] || fail "pr_body_injection_is_inert_and_not_in_output" "link not parsed"
pass "pr_body_injection_is_inert_and_not_in_output"

# output name independent of tag names
base="$(basename "$R")"
case "$base" in *v0.*) fail "output_name_independent_of_tag_names" "$base" ;; esac
pass "output_name_independent_of_tag_names"

# fixture marking
[ "$(jqr .parameters.explicit_source)" = "fixture" ] || fail "fixture_output_marked_fixture_and_suffix"
grep -q "WARNING: using FOF_GH_FIXTURE" "$T/last.log" || fail "fixture_output_marked_fixture_and_suffix" "no warning"
pass "fixture_output_marked_fixture_and_suffix"

# no gh call when a fixture is present
GH_MARKER="$T/gh-marker"
rm -f "$GH_MARKER"
clean_out
run 0 "fixture does not call gh" PATH="$STUB:$PATH" GH_MARKER="$GH_MARKER" "${FIX_ENV[@]}" -- "${BASE_ARGS[@]}"
[ ! -e "$GH_MARKER" ] || fail "fixture does not call gh" "gh was called"
pass "fixture does not call gh"

# real gh path (fake gh answers): source is gh, no fixture suffix
clean_out
run 0 "gh source" PATH="$STUB:$PATH" GH_STUB_MODE=ok -- --last 1 --lookback 1 --out-dir "$OUT"
R="$(result)"
[ "$(jq -r .parameters.explicit_source "$R")" = "gh" ] || fail "gh source" "source not gh"
case "$(basename "$R")" in *-fixture.json) fail "gh source" "fixture suffix on gh result" ;; esac
[ "$(jq -r '.values["v0.4.0"].fix_of_fix.explicit' "$R")" = "0" ] || fail "gh source" "explicit not 0 without labels"
pass "gh source result"

# ---- validation and security ------------------------------------------------
clean_out
run 2 "rejects_tag_with_leading_dash" -- --tags "-v0.1.0 v0.2.0" --offline --out-dir "$OUT"
run 2 "rejects_tag_with_shell_metachars" -- --tags 'v0.1.0;touch\ X v0.2.0' --offline --out-dir "$OUT"
run 2 "rejects_tag_with_shell_metachars (substitution)" -- --tags 'v0.1.0 v$(touch X).0.0' --offline --out-dir "$OUT"
[ ! -e "$CWD/X" ] || fail "rejects_tag_with_shell_metachars" "file created"
run 2 "unknown tag" -- --tags "v9.9.9 v9.9.10" --offline --out-dir "$OUT"
pass "tag validation"

run 2 "rejects_non_numeric_last_and_lookback (last)" -- --tags "$TAGS" --offline --last abc --out-dir "$OUT"
run 2 "rejects_non_numeric_last_and_lookback (lookback)" -- --tags "$TAGS" --offline --lookback 1x --out-dir "$OUT"
run 2 "rejects_out_of_range (last 0)" -- --tags "$TAGS" --offline --last 0 --out-dir "$OUT"
run 2 "rejects_out_of_range (last 21)" -- --tags "$TAGS" --offline --last 21 --out-dir "$OUT"
run 2 "rejects_out_of_range (lookback 0)" -- --tags "$TAGS" --offline --lookback 0 --out-dir "$OUT"
run 2 "rejects_out_of_range (lookback 11)" -- --tags "$TAGS" --offline --lookback 11 --out-dir "$OUT"
run 2 "rejects_unknown_option" -- --tags "$TAGS" --offline --bogus --out-dir "$OUT"
run 2 "offline needs tags" -- --offline --out-dir "$OUT"
run 2 "exclude must not start with dash" -- --tags "$TAGS" --offline --exclude "-x" --out-dir "$OUT"
[ "$(count_files "$OUT")" = "0" ] || fail "validation" "files written on rejected args"
pass "argument validation"

# out dir symlink escape
mkdir -p "$T/elsewhere"
ln -s "$T/elsewhere" "$T/link"
run 2 "out_dir_symlink_escape_refused" "${FIX_ENV[@]}" -- --tags "$TAGS" --last 1 --lookback 1 --out-dir "$T/link"
[ "$(count_files "$T/elsewhere")" = "0" ] || fail "out_dir_symlink_escape_refused" "file written through symlink"
pass "out_dir_symlink_escape_refused"

# gh releases that are not semver tags are skipped, --tags stays strict
clean_out
run 0 "non-semver gh release skipped" PATH="$STUB:$PATH" GH_STUB_MODE=ok GH_STUB_EXTRA=1 -- --last 1 --lookback 1 --out-dir "$OUT"
[ "$(jqr '.parameters.release_tags | index("nightly")')" = "null" ] || fail "non-semver gh release skipped" "nightly kept"
[ "$(jqr '.parameters.release_tags | length')" = "4" ] || fail "non-semver gh release skipped" "tag count"
run 2 "invalid --tags entry stays an error" -- --tags "v0.1.0 nightly" --offline --out-dir "$OUT"
pass "non-semver gh release skipped"

# git failures are fatal (corrupt object), no output file
cp -R "$REPO" "$T/repo-bad"
blob="$(git -C "$T/repo-bad" rev-parse v0.3.0:recent.txt)"
rm -f "$T/repo-bad/.git/objects/${blob:0:2}/${blob:2}"
clean_out
run 2 "git_failure_exits_2_no_output" "${FIX_ENV[@]}" -- "${BASE_ARGS[@]}" --repo-dir "$T/repo-bad"
[ "$(count_files "$OUT")" = "0" ] || fail "git_failure_exits_2_no_output" "output written"
[ "$(count_files "$SCRATCH_TMP")" = "0" ] || fail "git_failure_exits_2_no_output" "temp left"
pass "git_failure_exits_2_no_output"

# caps: lowered through the environment, reported as truncated
clean_out
run 0 "default caps" "${FIX_ENV[@]}" -- "${BASE_ARGS[@]}"
[ "$(jqr '.values["v0.4.0"].truncated_fixes | length')" = "0" ] || fail "default caps" "unexpected truncation"
for capvar in FOF_MAX_BLAME_FILES FOF_MAX_HUNKS; do
  clean_out
  run 0 "cap $capvar" "${FIX_ENV[@]}" "$capvar=1" -- "${BASE_ARGS[@]}"
  [ "$(jqr '.values["v0.4.0"].truncated_fixes | index(120) != null')" = "true" ] || fail "cap $capvar" "truncated_fixes lacks 120"
  [ "$(jqr '.values["v0.4.0"].pairs[] | select(.fix_pr == 120) | .truncated')" = "true" ] || fail "cap $capvar" "pair not marked truncated"
  [ "$(jqr '.values["v0.4.0"].pairs[] | select(.fix_pr == 120) | .introducing[0].pr')" = "110" ] || fail "cap $capvar" "hit before the cap lost"
  pass "cap $capvar reports truncation"
done
run 2 "cap raise refused" "${FIX_ENV[@]}" FOF_MAX_HUNKS=5001 -- "${BASE_ARGS[@]}"
run 2 "cap zero refused" "${FIX_ENV[@]}" FOF_MAX_BLAME_FILES=0 -- "${BASE_ARGS[@]}"
run 2 "cap non-numeric refused" "${FIX_ENV[@]}" FOF_MAX_BLAME_FILES=abc -- "${BASE_ARGS[@]}"
pass "caps may only be lowered"

# gh failures
GH_MARKER="$T/gh-marker"
rm -f "$GH_MARKER"
clean_out
run 2 "gh_failure_exits_2_no_output" PATH="$STUB:$PATH" GH_STUB_MODE=fail GH_MARKER="$GH_MARKER" -- --last 1 --lookback 1 --out-dir "$OUT"
[ -e "$GH_MARKER" ] || fail "gh_failure_exits_2_no_output" "gh stub not used"
[ "$(count_files "$OUT")" = "0" ] || fail "gh_failure_exits_2_no_output" "output written"
[ "$(count_files "$SCRATCH_TMP")" = "0" ] || fail "gh_failure_exits_2_no_output" "temp left"
pass "gh_failure_exits_2_no_output"

run 2 "gh_invalid_json_exits_2" PATH="$STUB:$PATH" GH_STUB_MODE=invalid -- --last 1 --lookback 1 --out-dir "$OUT"
[ "$(count_files "$OUT")" = "0" ] || fail "gh_invalid_json_exits_2" "output written"
pass "gh_invalid_json_exits_2"

run 2 "gh_limit_reached_exits_2" PATH="$STUB:$PATH" GH_STUB_MODE=limit -- --last 1 --lookback 1 --out-dir "$OUT"
[ "$(count_files "$OUT")" = "0" ] || fail "gh_limit_reached_exits_2" "output written"
pass "gh_limit_reached_exits_2"

run 2 "missing_gh_without_offline_exits_2" PATH="$NOGH" -- --tags "$TAGS" --last 1 --lookback 1 --out-dir "$OUT"
[ "$(count_files "$OUT")" = "0" ] || fail "missing_gh_without_offline_exits_2" "output written"
run 0 "offline works without gh" PATH="$NOGH" -- --tags "$TAGS" --last 1 --lookback 1 --offline --out-dir "$OUT"
[ "$(jqr .parameters.explicit_source)" = "commit-body" ] || fail "offline source"
[ "$(jqr '.values["v0.4.0"].fix_of_fix.explicit')" = "0" ] || fail "offline explicit must be 0"
pass "missing_gh_without_offline_exits_2"

# fixture refused in CI without explicit out dir
run 2 "fixture_refused_in_ci_without_out_dir" FOF_GH_FIXTURE="$T/fixture.json" CI=true -- --tags "$TAGS" --last 1 --lookback 1
run 2 "fixture_refused_in_github_actions_without_out_dir" FOF_GH_FIXTURE="$T/fixture.json" CI= GITHUB_ACTIONS=true -- --tags "$TAGS" --last 1 --lookback 1
[ ! -e "$CWD/benchmarks" ] || fail "fixture_refused_in_ci_without_out_dir" "wrote into default dir"
pass "fixture_refused_in_ci_without_out_dir"

# invalid fixture
echo "not json" >"$T/bad-fixture.json"
run 2 "invalid fixture" FOF_GH_FIXTURE="$T/bad-fixture.json" CI= -- --tags "$TAGS" --last 1 --lookback 1 --out-dir "$OUT"
run 2 "missing fixture" FOF_GH_FIXTURE="$T/nope.json" CI= -- --tags "$TAGS" --last 1 --lookback 1 --out-dir "$OUT"
pass "invalid fixtures refused"

# no partial file on failure (failure after the output dir exists)
clean_out
run 2 "no_partial_file_on_failure" PATH="$STUB:$PATH" GH_STUB_MODE=invalid -- --last 1 --lookback 1 --out-dir "$OUT"
[ "$(count_files "$OUT")" = "0" ] || fail "no_partial_file_on_failure" "$(ls -A "$OUT")"
pass "no_partial_file_on_failure"

# token never printed or stored
clean_out
run 0 "output_has_no_token" "${FIX_ENV[@]}" GH_TOKEN=SECRETSENTINEL GITHUB_TOKEN=SECRETSENTINEL -- "${BASE_ARGS[@]}"
! grep -rq "SECRETSENTINEL" "$OUT" "$T/last.log" || fail "output_has_no_token"
pass "output_has_no_token"

# temp dir removed on success and failure
[ "$(count_files "$SCRATCH_TMP")" = "0" ] || fail "temp_dir_removed_on_exit_and_on_failure" "temp left: $(ls -A "$SCRATCH_TMP")"
pass "temp_dir_removed_on_exit_and_on_failure"

# default lookback window can be truncated and is reported
clean_out
run 0 "window truncation" "${FIX_ENV[@]}" -- --tags "$TAGS" --last 1 --lookback 10 --out-dir "$OUT"
[ "$(jqr '.values["v0.4.0"].window_truncated')" = "true" ] || fail "window truncation"
pass "window_truncated reported"

# a committed fix-of-fix result must come from gh
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
for f in "$ROOT_DIR"/benchmarks/results/fix-of-fix-*.json; do
  [ -e "$f" ] || continue
  [ "$(jq -r .parameters.explicit_source "$f")" = "gh" ] || fail "committed result source" "$(basename "$f") is not from gh"
  case "$(basename "$f")" in *-fixture.json) fail "committed result source" "fixture file committed" ;; esac
done
pass "committed results come from gh"

echo "All fix-of-fix tests passed"
